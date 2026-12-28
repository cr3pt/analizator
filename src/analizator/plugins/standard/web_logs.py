"""Read-only, bounded parsing of default Apache and NGINX text log formats.

Apache: https://httpd.apache.org/docs/2.4/logs.html
NGINX: https://nginx.org/en/docs/http/ngx_http_log_module.html
Only recognized layout/paths are considered. No DNS, server config, or raw-line export.
"""
import re
from collections.abc import Iterable, Iterator
from datetime import datetime
from ipaddress import ip_address
from typing import TYPE_CHECKING

from analizator.contracts.types import Artifact, FileEntry
from analizator.plugins.standard.log_lines import iter_lines
from analizator.timeutil import parse_rfc3339_ns

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

APACHE_MODULE = "server.apache"
NGINX_MODULE = "server.nginx"
MAX_EVENTS_PER_FILE = 200_000
_ROTATION = r"(?:[.-][0-9]{1,14})?(?:\.gz|\.bz2)?"
_APACHE = re.compile(
    r"(?:(?:/private|/opt/homebrew|/usr/local)?/var/log/(?:apache2|httpd)|"
    r"/(?:apache24|apache2|xampp/apache)/logs)/(?P<base>access[._]log|error[._]log|other_vhosts_access\.log)"
    + _ROTATION, re.IGNORECASE | re.ASCII
)
_NGINX = re.compile(
    r"(?:(?:/opt/homebrew|/usr/local)?/var/log/nginx|/usr/local/nginx/logs|"
    r"/nginx(?:-[0-9]{1,3}(?:\.[0-9]{1,3}){1,2})?/logs)/(?P<base>access\.log|error\.log)"
    + _ROTATION, re.IGNORECASE | re.ASCII
)
_MONTHS = {month: i for i, month in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
_QUOTED = r'"(?:[^"\\\x00-\x1f]|\\[^\x00-\x1f])*"'
_ACCESS = re.compile(
    r'(?P<client>[^\s"\x00-\x1f]{1,255}) [^\s"\x00-\x1f]+ [^\s"\x00-\x1f]+ '
    r'\[(?P<day>\d{2})/(?P<mon>[A-Z][a-z]{2})/(?P<year>\d{4}):(?P<hms>\d{2}:\d{2}:\d{2}) '
    r'(?P<zone>[+-]\d{4})\] "(?P<request>(?:[^"\\\x00-\x1f]|\\[^\x00-\x1f])*)" '
    r'(?P<status>[1-5]\d{2}) (?P<bytes>\d{1,20}|-)(?: ' + _QUOTED + ' ' + _QUOTED + ')?',
    re.ASCII,
)
_REQUEST = re.compile(r"(?P<method>[A-Z]{1,24}) (?P<target>[^\s]+)(?: (?P<protocol>HTTP/\d(?:\.\d)?))?", re.ASCII)
_QUERY = re.compile(r"[?#;]|%(?:3f|23|3b)|\\", re.IGNORECASE | re.ASCII)
_PATH = re.compile(r"/[A-Za-z0-9/._~%!$&'()*+,=:@-]{0,1023}", re.ASCII)
_LEVELS = r"emerg|alert|crit|error|warn|notice|info|debug"
_APACHE_ERROR = re.compile(
    r"\[(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) (?P<mon>[A-Z][a-z]{2}) +(?P<day>\d{1,2}) "
    r"(?P<hms>\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?) (?P<year>\d{4})\] "
    r"\[(?:(?P<component>[a-zA-Z0-9_]{1,48}):)?(?P<level>" + _LEVELS + r"|trace[1-8])\] "
    r"(?:\[pid (?P<pid>\d{1,10})(?::tid (?P<tid>\d{1,20}))?\] )?"
    r"(?:\[(?:client|remote) [^\]\x00-\x1f]{1,128}\] )?(?:(?P<code>AH\d{5}): )?",
    re.ASCII,
)
_NGINX_ERROR = re.compile(
    r"(?P<day>\d{4}/\d{2}/\d{2}) (?P<hms>\d{2}:\d{2}:\d{2}) \[(?P<level>" + _LEVELS + r")\] "
    r"(?P<pid>\d{1,10})#(?P<tid>\d{1,20}): (?:\*(?P<connection>\d{1,20}) )?",
    re.ASCII,
)


def _classify(entry: FileEntry, pattern: re.Pattern[str]) -> str | None:
    if entry.kind != "file" or not entry.allocated or entry.size <= 0:
        return None
    match = pattern.fullmatch(entry.path)
    return match["base"].lower() if match else None


def is_apache_log(entry: FileEntry) -> bool:
    return _classify(entry, _APACHE) is not None


def is_nginx_log(entry: FileEntry) -> bool:
    return _classify(entry, _NGINX) is not None


def _apache_wall(match: re.Match[str]) -> str | None:
    month = _MONTHS.get(match["mon"])
    if month is None:
        return None
    return f'{match["year"]}-{month:02d}-{int(match["day"]):02d}T{match["hms"]}'


def _clock(wall: str | None, offset: str | None = None) -> tuple[int | None, dict[str, object]] | None:
    if wall is None:
        return None
    try:
        # Validate wall-clock timestamps even when there is no explicit timezone.
        datetime.fromisoformat(wall)
    except ValueError:
        return None
    stamp = None
    if offset is not None:
        wall += f"{offset[:3]}:{offset[3:]}"
        stamp = parse_rfc3339_ns(wall)
        if stamp is None and offset != "-0000":
            return None
    return stamp, {"source_time": wall, "timestamp_basis": "source_clock" if stamp is not None else "unknown_zone"}


def _request_data(request: str) -> dict[str, object]:
    match = _REQUEST.fullmatch(request)
    if not match:
        return {}
    data: dict[str, object] = {"method": match["method"]}
    if match["protocol"]:
        data["protocol"] = match["protocol"]
    # Omit authority and absolute forms entirely, and never percent-decode or interpret paths.
    target = _QUERY.split(match["target"], maxsplit=1)[0]
    if not target.startswith("//") and _PATH.fullmatch(target):
        data["request_path"] = target
    return data


def _access(line: str, virtual_hosts: bool) -> tuple[int | None, dict[str, object]] | None:
    if virtual_hosts:
        host, sep, line = line.partition(" ")
        if not sep or re.fullmatch(r"[a-zA-Z0-9.:-]{1,255}", host) is None:
            return None
    match = _ACCESS.fullmatch(line)
    if match is None:
        return None
    clock = _clock(_apache_wall(match), match["zone"])
    if clock is None:
        return None
    timestamp_ns, data = clock
    data.update(status=int(match["status"]), **_request_data(match["request"]))
    if match["bytes"] != "-":
        data["bytes_sent"] = int(match["bytes"])
    try:
        if "%" not in match["client"]:  # A scoped IP can otherwise retain arbitrary scope text.
            data["client_ip"] = str(ip_address(match["client"]))
    except ValueError:
        pass  # Hostnames and arbitrary alternate input are not persisted.
    return timestamp_ns, data


def _error(line: str, apache: bool) -> tuple[int | None, dict[str, object]] | None:
    match = (_APACHE_ERROR if apache else _NGINX_ERROR).match(line)
    if match is None:
        return None
    wall = _apache_wall(match) if apache else f'{match["day"].replace("/", "-")}T{match["hms"]}'
    clock = _clock(wall)
    if clock is None:
        return None
    timestamp_ns, data = clock
    data["server_level"] = match["level"]
    for field in ("component", "code") if apache else ():
        if match[field] is not None:
            data[field] = match[field]
    for field in ("pid", "tid") if apache else ("pid", "tid", "connection"):
        if match[field] is not None:
            data[field] = int(match[field])
    return timestamp_ns, data


def _scan(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str], *,
          apache: bool) -> Iterator[Artifact]:
    module, pattern = (APACHE_MODULE, _APACHE) if apache else (NGINX_MODULE, _NGINX)
    for entry in entries:
        base = _classify(entry, pattern)
        if base is None:
            continue
        events = 0
        nonblank = False
        is_error = base.startswith("error")
        kind = "web_error" if is_error else "web_access"
        for line_no, line in iter_lines(fs, entry, errors):
            nonblank = nonblank or bool(line.strip())
            parsed = _error(line, apache) if is_error else _access(line, base == "other_vhosts_access.log")
            if parsed is None:
                continue
            if events >= MAX_EVENTS_PER_FILE:
                errors.append(f"{entry.path[:400]}: server log event limit reached")
                break
            events += 1
            ts, data = parsed
            yield Artifact(module, kind, entry.path, ts, {**data, "line": line_no, "severity": "info"}).normalized_time()
        if nonblank and not events:
            errors.append(f"{entry.path[:400]}: no supported server log records found")


def scan_apache(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    return _scan(fs, entries, errors, apache=True)


def scan_nginx(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    return _scan(fs, entries, errors, apache=False)
