"""Read selected PostgreSQL server logs without preserving SQL or messages."""
import csv
import json
import re
from collections.abc import Iterable, Iterator
from ipaddress import ip_address

from analizator.contracts.protocols import FileSystem
from analizator.contracts.types import Artifact, FileEntry
from analizator.plugins.standard.log_lines import iter_lines
from analizator.timeutil import parse_rfc3339_ns

MODULE = "server.postgresql"
_MAX_RECORD = 128 << 10
_MAX_ROWS_IN_RECORD = 32
_INSTALL = re.compile(
    r"(?:^|/)(?:var/log/postgresql|var/lib/(?:postgresql|pgsql)/[^/]+(?:/[^/]+)?/(?:log|pg_log)|"
    r"program files(?: \(x86\))?/postgresql/\d+(?:\.\d+)?/data/(?:log|pg_log)|"
    r"(?:opt/homebrew|usr/local)/var/postgres(?:ql(?:@\d+)?)?/(?:log|pg_log)|"
    r"library/postgresql/\d+(?:\.\d+)?/data/(?:log|pg_log))/"
)
_FILENAME = re.compile(
    r"postgresql(?:-[a-z0-9][a-z0-9_.-]{0,80})?\.(csv|json|log)(?:\.\d{1,4})?(?:\.(?:gz|bz2))?\Z"
)
_CLOCK = r"[0-9]{4}-[0-9]{2}-[0-9]{2}[ T][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?"
_TIMESTAMP = re.compile(rf"({_CLOCK}) ?(Z|[+-][0-9]{{2}}(?::?[0-9]{{2}})?|[A-Za-z0-9_+/-]{{1,32}})?\Z")
_TEXT = re.compile(rf"^({_CLOCK}(?: [A-Za-z0-9_+:/-]{{1,32}})?) +\[([0-9]{{1,10}})\] +"
                   r"(?:[^\s:]{1,256} )?(DEBUG[1-5]?|INFO|NOTICE|WARNING|ERROR|LOG|FATAL|PANIC): *(.*)$")
_LEVEL = frozenset({"DEBUG", "DEBUG1", "DEBUG2", "DEBUG3", "DEBUG4", "DEBUG5", "INFO", "NOTICE",
                    "WARNING", "ERROR", "LOG", "FATAL", "PANIC"})
_STATE = re.compile(r"[0-9A-Z]{5}\Z")
_SESSION = re.compile(r"[0-9a-fA-F]{1,8}\.[0-9a-fA-F]{1,8}\Z")
_IDENTIFIER = re.compile(r"[\w.@ -]{1,64}\Z")
_BACKEND = frozenset({"client backend", "autovacuum worker", "autovacuum launcher", "background writer",
                      "checkpointer", "startup", "walwriter", "walsender", "walreceiver", "parallel worker",
                      "logical replication worker", "logical replication launcher"})


def _layout(entry: FileEntry) -> str | None:
    if entry.kind != "file" or not entry.allocated or entry.size <= 0:
        return None
    path = entry.path.replace("\\", "/").casefold()
    if not (root := _INSTALL.search(path)):
        return None
    name = _FILENAME.fullmatch(path[root.end():])
    return name[1] if name else None


def is_postgresql_log(entry: FileEntry) -> bool:
    return _layout(entry) is not None


def _timestamp(value: object) -> tuple[str, int | None] | None:
    if not isinstance(value, str) or not (match := _TIMESTAMP.fullmatch(value)):
        return None
    clock, zone = match.groups()
    if zone is None or zone not in ("Z", "UTC", "GMT") and not re.fullmatch(r"[+-][0-9]{2}(?::?[0-9]{2})?", zone):
        # A PostgreSQL timezone abbreviation is not necessarily a unique UTC offset.
        return (value, None) if parse_rfc3339_ns(clock.replace(" ", "T") + "Z") is not None else None
    if zone in ("Z", "UTC", "GMT"):
        zone = "Z"
    elif len(zone) == 3:
        zone += ":00"
    elif len(zone) == 5:
        zone = f"{zone[:3]}:{zone[3:]}"
    ts = parse_rfc3339_ns(clock.replace(" ", "T") + zone)
    return (value, ts) if ts is not None and -(1 << 63) <= ts < (1 << 63) else None


def _number(value: object, bytes_: int = 4) -> int | None:
    if isinstance(value, str) and 1 <= len(value) <= 19 and value.isascii() and value.isdecimal():
        value = int(value)
    return value if type(value) is int and 0 <= value < (1 << (bytes_ * 8 - 1)) else None


def _ip(value: object) -> str | None:
    if isinstance(value, str) and 1 <= len(value) <= 45 and "%" not in value:
        try:
            return str(ip_address(value))
        except ValueError:
            pass
    return None


def _event(
    entry: FileEntry, line: int, layout: str, values: dict[str, object],
) -> Artifact | None:
    stamp, level = _timestamp(values.get("timestamp")), values.get("level")
    pid = _number(values.get("pid"))
    if stamp is None or not isinstance(level, str) or level not in _LEVEL or not pid:
        return None
    state = values.get("sqlstate")
    session = values.get("session")
    sequence = _number(values.get("sequence"), 8)
    if layout != "log" and (not isinstance(session, str) or not _SESSION.fullmatch(session)
                            or not sequence):
        return None
    if (layout == "csv" or state is not None) and (not isinstance(state, str) or not _STATE.fullmatch(state)):
        return None
    source_time, ts = stamp
    data: dict[str, object] = {"line": line, "source_time": source_time, "pid": pid, "level": level}
    if isinstance(state, str):
        data["sqlstate"] = state
    if isinstance(session, str) and sequence is not None:
        data.update(session_id=session, session_line=sequence)
    for key in ("user", "database"):
        value = values.get(key)
        if isinstance(value, str) and _IDENTIFIER.fullmatch(value):
            data[key] = value
    backend = values.get("backend")
    if isinstance(backend, str) and backend in _BACKEND:
        data["backend_type"] = backend
    if ip := _ip(values.get("remote_host")):
        data["remote_ip"] = ip
        port = _number(values.get("remote_port"))
        if port is not None and 1 <= port <= 65535:
            data["remote_port"] = port
    if (state == "28P01" or values.get("password_failed") is True) and level in ("ERROR", "FATAL"):
        data.update(event="password_authentication_failed", severity="medium")
    elif state == "28000" and level in ("ERROR", "FATAL"):
        data.update(event="authorization_rejected", severity="medium")
    else:
        data["severity"] = "info"
    kind = {"csv": "postgresql_csv_log", "json": "postgresql_json_log", "log": "postgresql_text_log"}[layout]
    return Artifact(MODULE, kind, entry.path, ts, data)


def _csv_values(row: list[str]) -> dict[str, object]:
    # The first 23 fields have been stable across these PostgreSQL csvlog layouts.
    if len(row) not in (23, 24, 25, 26):
        return {}
    host, _, port = row[4].rpartition(":")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return {"timestamp": row[0], "user": row[1], "database": row[2], "pid": row[3],
            "remote_host": host, "remote_port": port, "session": row[5], "sequence": row[6],
            "level": row[11], "sqlstate": row[12], "backend": row[23] if len(row) >= 24 else None}


def _json_values(line: str) -> dict[str, object]:
    val = json.loads(line)
    if not isinstance(val, dict) or not isinstance(val.get("message"), str):
        return {}
    return {"timestamp": val.get("timestamp"), "user": val.get("user"), "database": val.get("dbname"),
            "pid": val.get("pid"), "remote_host": val.get("remote_host"), "remote_port": val.get("remote_port"),
            "session": val.get("session_id"), "sequence": val.get("line_num"), "level": val.get("error_severity"),
            # PostgreSQL may omit state_code in terse output. Preserve no guessed code.
            "sqlstate": val.get("state_code"), "backend": val.get("backend_type")}


def _text_values(line: str) -> dict[str, object]:
    if not (match := _TEXT.fullmatch(line)):
        return {}
    timestamp, pid, level, message = match.groups()
    return {"timestamp": timestamp, "level": level, "pid": pid,
            "password_failed": message.startswith('password authentication failed for user "')}


class _CSVLines:
    """Bound bytes and physical line count per csv.reader record, including quoted newlines."""

    def __init__(self, source: Iterator[tuple[int, str]]) -> None:
        self.source = source
        self.last = self.start = self.line_count = self.length = 0

    def __iter__(self):
        return self

    def __next__(self) -> str:
        number, line = next(self.source)
        if not self.line_count:
            self.start = number
        elif number != self.last + 1:
            raise ValueError("CSV record crossed omitted input")
        self.last = number
        self.line_count += 1
        self.length += len(line.encode("utf-8")) + 1
        if self.line_count > _MAX_ROWS_IN_RECORD or self.length > _MAX_RECORD:
            raise ValueError("CSV record limit")
        return line + "\n"

    def reset(self) -> None:
        self.start = self.line_count = self.length = 0


def _scan_file(fs: FileSystem, entry: FileEntry, errors: list[str], layout: str) -> Iterator[Artifact]:
    lines = iter_lines(fs, entry, errors)
    good = bad = 0
    if layout == "csv":
        bounded = _CSVLines(lines)
        reader = csv.reader(bounded, strict=True)
        try:
            for row in reader:
                if row:
                    if art := _event(entry, bounded.start, layout, _csv_values(row)):
                        good += 1
                        yield art
                    else:
                        bad += 1
                bounded.reset()
        except (csv.Error, ValueError):
            errors.append(f"{entry.path[:400]}: incomplete or oversized PostgreSQL CSV record; rest skipped")
        finally:
            lines.close()
    else:
        parse = _json_values if layout == "json" else _text_values
        for line_num, line in lines:
            if not line.strip():
                continue
            # Traditional stderr adds DETAIL/HINT/STATEMENT/CONTEXT lines after
            # a record. Deliberately do not retain them or treat them as new events.
            if layout == "log" and (line.startswith(("\t", " ")) or re.search(
                    r"\] +(?:[^\s:]+ )?(?:DETAIL|HINT|CONTEXT|STATEMENT):", line[:1024])):
                continue
            try:
                values = parse(line)
            except (ValueError, RecursionError):
                bad += 1
                continue
            if art := _event(entry, line_num, layout, values):
                good += 1
                yield art
            else:
                bad += 1
    if not good:
        errors.append(f"{entry.path[:400]}: no recognized PostgreSQL log records")
    if bad:
        errors.append(f"{entry.path[:400]}: skipped {bad} unrecognized PostgreSQL log records")


def scan(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    for entry in entries:
        if layout := _layout(entry):
            yield from _scan_file(fs, entry, errors, layout)
