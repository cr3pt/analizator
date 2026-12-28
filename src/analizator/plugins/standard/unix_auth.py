# FILE: src/analizator/plugins/standard/unix_auth.py
"""Authentication logs (T-031a, T-030): Linux /var/log/auth.log* (Debian/Ubuntu) and
/var/log/secure* (RHEL); macOS /private/var/log/system.log* and secure.log* (sudo before 10.12;
later sudo goes to Unified Logs). Plain, .gz or .bz2.
Lines are classic syslog ("Nov 14 22:13:20 host prog[pid]: msg", year
suggested from the file mtime, no inferred offset) or RFC 3339 ("2023-11-14T22:13:20.123+01:00 host prog[pid]: msg").
Recognised: sshd accepted/failed/invalid user, sudo commands, su, new users/groups.
"""
import bz2
import gzip
import re
import zlib
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from analizator.contracts.types import Artifact, FileEntry
from analizator.timeutil import parse_rfc3339_ns

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MODULE = "linux.auth"
MAC_MODULE = "macos.auth"
MAX_FILE = 256 << 20
MAX_EVENTS = 500_000
AUTH_LOG = re.compile(r"^(?:/private)?/var/log/(?:auth\.log|secure|secure\.log|system\.log)(?:\.\d+)?"
                      r"(?:\.gz|\.bz2)?$")
_MAC_LOG = re.compile(r"/(?:system|secure)\.log[^/]*$")
_SYSLOG = re.compile(r"^(?P<mon>[A-Z][a-z]{2}) +(?P<day>\d{1,2}) (?P<hms>\d\d:\d\d:\d\d) (?P<host>\S+) "
                     r"(?P<prog>[^\s\[:]+)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$")
_RFC = re.compile(r"^(?P<ts>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)) (?P<host>\S+) "
                  r"(?P<prog>[^\s\[:]+)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$")
_MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
_RULES: tuple[tuple[str, re.Pattern[str], str, tuple[str, ...]], ...] = (
    ("sshd", re.compile(r"^Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"),
     "ssh_login", ("T1078",)),
    ("sshd", re.compile(r"^Failed (?P<method>\S+) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port "
                        r"(?P<port>\d+)"), "ssh_failed", ("T1110.001",)),
    ("sshd", re.compile(r"^Invalid user (?P<user>\S*) from (?P<ip>\S+)"), "ssh_invalid_user", ("T1110.001",)),
    ("sudo", re.compile(r"^\s*(?P<user>\S+) : (?:(?P<error>[^;]+?) ; )?TTY=(?P<tty>[^;]*) ; PWD=(?P<pwd>[^;]*) ; "
                        r"USER=(?P<target>[^;]*) ;(?: [^;]* ;)* COMMAND=(?P<command>.*)$"), "sudo", ("T1548.003",)),
    ("su", re.compile(r"^(?:\(to (?P<target>\S+)\) (?P<user>\S+) on|pam_unix\(su(?:-l)?:session\): session opened "
                      r"for user (?P<target2>[^\s(]+)(?:\(uid=\d+\))? by (?P<user2>[^\s(]*))"), "su", ("T1548",)),
    ("useradd", re.compile(r"^new user: name=(?P<user>[^,]+)"), "user_created", ("T1136.001",)),
    ("groupadd", re.compile(r"^new group: name=(?P<group>[^,]+)"), "group_created", ()),
)


def log_clock(m: re.Match[str], year: int) -> tuple[int | None, dict[str, object]]:
    if ts := m.groupdict().get("ts"):
        stamp = parse_rfc3339_ns(ts)
        return stamp, {"source_time": ts}
    original = m.string[m.start("mon"):m.end("hms")]
    return None, {"source_time": original, "source_year_hint": year, "source_precision_ns": 10**9}


def events(lines: Iterable[str], path: str, year: int, mtime_month: int) -> Iterator[Artifact]:
    for line in lines:
        m = _SYSLOG.match(line) or _RFC.match(line)
        if m is None:
            continue
        prog = m["prog"]
        hit = classify(prog, m["msg"])
        if hit is None:
            continue
        kind, fields, attack, sev = hit
        y = year - 1 if "mon" in m.groupdict() and m["mon"] and _MONTHS.get(m["mon"], 0) > mtime_month else year
        stamp, clock = log_clock(m, y)
        yield Artifact(MAC_MODULE if _MAC_LOG.search(path) else MODULE, "auth_event", path, stamp, {
            "severity": sev, "event": kind, "host": m["host"][:255], "program": prog,
            "pid": int(m["pid"]) if m["pid"] else None, **fields, **clock, "line": line[:2000]}, attack)


def classify(prog: str, msg: str) -> tuple[str, dict[str, str], tuple[str, ...], str] | None:
    """(event kind, fields, ATT&CK ids, severity) for a recognised auth message; shared with the journal."""
    for want, rx, kind, attack in _RULES:
        if prog != want or (hit := rx.match(msg)) is None:
            continue
        fields = {k.rstrip("2"): v[:1000] for k, v in hit.groupdict().items() if v is not None}
        sev = "medium" if kind == "ssh_login" and fields.get("user") == "root" or kind == "user_created" else "info"
        return kind, fields, attack, sev
    return None


def _text(data: bytes, path: str) -> str:
    if path.endswith(".gz"):
        d = zlib.decompressobj(31)
        data = d.decompress(data, MAX_FILE)
    elif path.endswith(".bz2"):
        data = bz2.BZ2Decompressor().decompress(data, MAX_FILE)
    return data.decode("utf-8", "backslashreplace")


def scan_authlog(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    left = MAX_EVENTS
    for e in entries:
        if e.kind != "file" or not e.allocated or not AUTH_LOG.match(e.path):
            continue
        try:
            if e.size > MAX_FILE:
                raise OSError(f"{e.size} bytes exceeds {MAX_FILE}")
            body = _text(fs.read(e.path, 0, e.size), e.path)
        except (OSError, EOFError, zlib.error, gzip.BadGzipFile) as exc:
            errors.append(f"{e.path}: {exc}")
            continue
        ref = datetime.fromtimestamp((e.mtime_ns or 0) / 1e9, UTC)
        for art in events(body.splitlines(), e.path, ref.year, ref.month):
            yield art
            left -= 1
            if left <= 0:
                errors.append(f"auth logs: limit of {MAX_EVENTS} events reached")
                return
