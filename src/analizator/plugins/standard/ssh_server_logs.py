"""Dedicated OpenSSH server file logs; generic auth.log, secure and journals have other detectors."""
from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Iterator
from datetime import date, datetime, time
from typing import TYPE_CHECKING

from analizator.contracts.types import Artifact, FileEntry
from analizator.plugins.standard.log_lines import iter_lines
from analizator.timeutil import parse_rfc3339_ns

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MODULE = "server.ssh"
MAX_EVENTS = 25_000
_MAX_MESSAGE = 8192
_DATE = r"[0-9]{4}-[0-9]{2}-[0-9]{2}"
_TIME = r"[0-9]{2}:[0-9]{2}:[0-9]{2}"
_MONTH = "Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec"
_MONTHS = {month: i for i, month in enumerate(_MONTH.split("|"), 1)}
_PATH = re.compile(
    r"(?P<win>/programdata/ssh/logs)/sshd\.log"
    r"|(?P<unix>/(?:private/)?var/log(?:/ssh)?)/(?:sshd\.log|(?<=/ssh/)ssh\.log)"
)
_ROTATION = re.compile(r"(?:[.-](?:[0-9]{1,6}|[0-9]{8}))?(?:\.(?:gz|bz2))?")
_WINDOWS = re.compile(rf"(?P<pid>[0-9]{{1,10}}) (?P<clock>{_DATE} {_TIME}\.[0-9]{{3}}) (?P<msg>.+)")
_ISO = re.compile(rf"(?P<clock>{_DATE}T{_TIME}(?:\.[0-9]{{1,9}})?(?:Z|[+-][0-9]{{2}}:[0-9]{{2}})) "
                  r"[^\s]{1,255} sshd(?:-session|-auth)?(?:\[(?P<pid>[0-9]{1,10})\])?: (?P<msg>.+)")
_SYSLOG = re.compile(rf"(?P<clock>(?:{_MONTH}) +[0-9]{{1,2}} {_TIME}) "
                     r"[^\s]{1,255} sshd(?:-session|-auth)?(?:\[(?P<pid>[0-9]{1,10})\])?: (?P<msg>.+)")
_ACCOUNT = r"(?P<user>[^\s\x00-\x1f\x7f]{1,128})"
_CLIENT = r"(?P<ip>[0-9a-fA-F:.]{1,64})"
_PORT = r"(?P<port>[0-9]{1,5})"
_LOGIN = re.compile(
    rf"(?P<outcome>Accepted|Failed|Partial) (?P<method>[a-zA-Z0-9_-]{{1,40}}(?:/[a-zA-Z0-9_-]{{1,40}})?) "
    rf"for (?P<invalid>invalid user )?{_ACCOUNT} from {_CLIENT} port {_PORT} ssh2(?=$|[ :])"
)
_INVALID = re.compile(rf"Invalid user {_ACCOUNT} from {_CLIENT}(?: port {_PORT})?(?=$| )")
_MAX_AUTH = re.compile(
    rf"(?:error: )?maximum authentication attempts exceeded for (?P<invalid>invalid user )?"
    rf"{_ACCOUNT} from {_CLIENT} port {_PORT} ssh2(?=$| )"
)


def _layout(path: str) -> str | None:
    name = path.replace("\\", "/").casefold()
    m = _PATH.match(name)
    if m is None or not _ROTATION.fullmatch(name[m.end():]):
        return None
    return "openssh_windows_file" if m["win"] is not None else "openssh_unix_file"


def is_ssh_log(entry: FileEntry) -> bool:
    return entry.allocated and entry.kind == "file" and entry.size > 0 and _layout(entry.path) is not None


def parse_message(message: str) -> dict[str, int | str | bool] | None:
    """Extract allowlisted authentication fields; no raw messages or public key identifiers."""
    if len(message) > _MAX_MESSAGE or not message.isprintable():
        return None
    match = _LOGIN.match(message)
    if match is not None:
        event = {"Accepted": "ssh_login", "Failed": "ssh_failed", "Partial": "ssh_partial"}[match["outcome"]]
    elif (match := _INVALID.match(message)) is not None:
        # The optional port can't be bypassed by regex backtracking when malformed.
        if match["port"] is None and message[match.end():].startswith(" port"):
            return None
        event = "ssh_invalid_user"
    elif (match := _MAX_AUTH.match(message)) is not None:
        event = "ssh_max_auth_attempts"
    else:
        return None
    fields = match.groupdict()
    port = int(fields["port"]) if fields.get("port") else None
    if port is not None and not 1 <= port <= 65535:
        return None
    try:
        ip = str(ipaddress.ip_address(match["ip"]))
    except ValueError:
        return None
    user = match["user"]
    data: dict[str, int | str | bool] = {
        "event": event, "client_ip": ip, "user": user, "severity": "medium" if event == "ssh_login" and user == "root" else "info",
    }
    if port is not None:
        data["client_port"] = port
    if method := fields.get("method"):
        data["auth_method"] = method.casefold()
    if fields.get("invalid") is not None:
        if event == "ssh_login":
            return None
        data["invalid_user"] = True
    return data


def _event(
    path: str, layout: str, number: int, line: str,
) -> Artifact | None:
    if len(line) > _MAX_MESSAGE or not line.isprintable():
        return None
    source_time = None
    stamp = None
    pid = None
    if layout == "openssh_windows_file":
        # Win32-OpenSSH's w32log.c uses GetLocalTime, so the timestamp has no recorded zone.
        if (match := _WINDOWS.fullmatch(line)) is None:
            return None
        source_time = match["clock"].replace(" ", "T", 1)
        try:
            datetime.fromisoformat(source_time)
        except ValueError:
            return None
    elif (match := _ISO.fullmatch(line)) is not None:
        source_time = match["clock"]
        stamp = parse_rfc3339_ns(source_time)
        if stamp is None or not -(2**63) <= stamp < 2**63:
            return None
    elif (match := _SYSLOG.fullmatch(line)) is not None:
        source_time = match["clock"]
        try:
            # Leap year only for field validation; never infer a year or offset.
            month, day, hms = source_time.split()
            h, m, sec = map(int, hms.split(":"))
            date(2000, _MONTHS[month], int(day))
            time(h, m, sec)
        except ValueError:
            return None
    # sshd -E may write plain unprefixed messages, but only recognize them in dedicated UNIX paths.
    if match is not None:
        line = match["msg"]
        if match["pid"] is not None:
            pid = int(match["pid"])
            if not 0 < pid < 2**32:
                return None
    data = parse_message(line)
    if data is None:
        return None
    data.update(line=number, layout=layout)
    if source_time is not None:
        data["source_time"] = source_time
    if pid is not None:
        data["pid"] = pid
    return Artifact(MODULE, "ssh_server_event", path, stamp, data)


def scan(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    for e in entries:
        if not (e.allocated and e.kind == "file" and e.size > 0 and (layout := _layout(e.path))):
            continue
        count = 0
        for number, line in iter_lines(fs, e, errors):
            artifact = _event(e.path, layout, number, line)
            if artifact is None:
                continue
            if count >= MAX_EVENTS:
                errors.append(f"{MODULE}: {e.path[:400]}: limit {MAX_EVENTS} zapisanych zdarzeń")
                break
            count += 1
            yield artifact
