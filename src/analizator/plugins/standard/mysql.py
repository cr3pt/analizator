"""Read-only MySQL/MariaDB detector. Server logs are data, never SQL to execute."""
import io
import re
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from analizator.artifacts.mysql_binlog import MAGIC, events
from analizator.contracts.types import Artifact, FileEntry
from analizator.plugins.standard.log_lines import iter_lines
from analizator.preview.run import FsSource

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MODULE = "mysql"
UUID = re.compile(r"(?im)^\s*server-uuid\s*=\s*([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\s*$")
STAMP = r"(?:\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)?|\d{6}\s+\d?\d:\d\d:\d\d)"
GENERAL = re.compile(rf"^(?:({STAMP})\s+)?\s*(\d+)\s+(Query|Execute|Connect|Quit|Init DB|Prepare|Close stmt)\b\s*(.*)", re.I)
ERROR = re.compile(rf"^({STAMP})\s+(?:\d+\s+)?\[(ERROR|Warning|Note|System|Server)\]\s*(.*)", re.I)


def _ns(stamp: str) -> int | None:
    try:
        dt = datetime.fromisoformat(stamp)
        if dt.tzinfo is not None:
            delta = dt - datetime(1970, 1, 1, tzinfo=UTC)
            ns = (delta.days * 86400 + delta.seconds) * 1_000_000_000 + delta.microseconds * 1000
            return ns if -(1 << 63) <= ns < 1 << 63 else None
    except (ValueError, OverflowError):
        pass
    return None  # preserve server-local timestamps without inventing a timezone


def _logs(lines: Iterable[tuple[int, str]] | str) -> Iterator[tuple[str, int | None, dict[str, Any]]]:
    slow: dict[str, Any] | None = None
    pending: dict[str, Any] | None = None
    sql: list[str] = []
    arguments: list[str] = []
    if isinstance(lines, str):
        lines = enumerate(io.StringIO(lines), 1)
    for line_no, line in lines:
        line = line.rstrip("\r\n")
        if line.startswith("# Time:"):
            if pending:
                pending["argument"] = "\n".join(arguments)
                yield "general_log", _ns(pending["timestamp"]), pending
                pending = None
                arguments.clear()
            if slow:
                slow["sql"] = "\n".join(sql).strip()
                sql.clear()
            if slow and slow["sql"]:
                yield "slow_log", slow.pop("time_ns"), slow
            stamp = line[7:].strip()
            slow = {"line": line_no, "timestamp": stamp, "time_ns": _ns(stamp), "sql": ""}
        elif slow is not None:
            if line.startswith("# User@Host:"):
                slow["user_host"] = line[12:].strip()
            elif line.startswith("# Query_time:"):
                slow.update({k.lower(): v for k, v in re.findall(
                    r"(Query_time|Lock_time|Rows_sent|Rows_examined):\s*([\d.]+)", line)})
            elif m := re.match(r"SET timestamp=(\d{1,10});", line):
                if slow["time_ns"] is None and int(m[1]) <= 0xFFFFFFFF:
                    slow["time_ns"] = int(m[1]) * 1_000_000_000
            elif not line.startswith("#"):
                sql.append(line)
        elif m := ERROR.match(line):
            yield "error_log", _ns(m[1]), {"line": line_no, "timestamp": m[1], "level": m[2], "message": m[3]}
        elif m := GENERAL.match(line):
            if pending:
                pending["argument"] = "\n".join(arguments)
                yield "general_log", _ns(pending["timestamp"]), pending
            pending = {"line": line_no, "timestamp": m[1] or "", "thread": m[2], "command": m[3], "argument": m[4]}
            arguments = [m[4]]
        elif pending:
            arguments.append(line)
    if pending:
        pending["argument"] = "\n".join(arguments)
        yield "general_log", _ns(pending["timestamp"]), pending
    if slow:
        slow["sql"] = "\n".join(sql).strip()
    if slow and slow["sql"]:
        yield "slow_log", slow.pop("time_ns"), slow


def _accounts(src: FsSource) -> Iterator[dict[str, Any]]:
    from analizator.preview.innodb_pages import Space, scan_leaves
    from analizator.preview.innodb_rows import LIVE, Stats, rows
    from analizator.preview.innodb_sdi import tables

    space = Space(src)
    for tab in tables(space):
        if tab.name.lower() != "user":
            continue
        fields = {c.name.lower(): i for i, c in enumerate(tab.columns)
                  if c.name.lower() in ("host", "user", "plugin", "account_locked")}
        if not {"user", "host"} <= fields.keys():
            continue
        leaves, _ = scan_leaves(space)
        stats = Stats()
        for row in rows(space, tab, leaves, src.size, stats):
            if row.source == LIVE:
                yield {k: str(row.values[i]) for k, i in fields.items()}
        if stats.notes:
            raise ValueError("incomplete account fields: " + ", ".join(stats.notes))
        if stats.damaged:
            raise ValueError(f"{stats.damaged} damaged account records")
        return
    raise ValueError("mysql.user table definition unavailable")


def _records(src: FsSource, path: str, errors: list[str], lines: Iterable[tuple[int, str]]) -> Iterator[Artifact]:
    name = src.name.lower()
    if src.read(0, 4) == MAGIC:
        warnings: list[str] = []
        for event in events(src, warnings, limit=None):
            ts = event.pop("time_ns")
            yield Artifact(MODULE, "binlog_" + event["op"].lower(), path, ts, event)
        errors.extend(f"mysql: {path}: {msg}" for msg in warnings)
    elif name == "mysql.ibd":
        for fields in _accounts(src):
            yield Artifact(MODULE, "account", path, None, fields)
    elif name == "auto.cnf":
        for _, line in lines:
            if m := UUID.search(line):
                yield Artifact(MODULE, "server_uuid", path, None, {"server_uuid": m[1]})
    elif name.endswith((".log", ".err")):
        for kind, ts, fields in _logs(lines):
            yield Artifact(MODULE, kind, path, ts, fields)


def _likely_log(path: str, name: str) -> bool:
    return name.endswith((".log", ".err")) and (
        "mysql" in path or "mariadb" in path or name in {"general.log", "slow.log", "slow-query.log"}
        or name.endswith("-slow.log"))


def is_mysql_file(e: FileEntry) -> bool:
    if e.kind != "file" or not e.size:
        return False
    path = e.path.lower()
    name = path.rsplit("/", 1)[-1]
    return bool(_likely_log(path, name) or name.endswith(".err") or name in ("mysql.ibd", "auto.cnf")
                or re.search(r"\.\d{6,}$", name) or name.endswith((".binlog", ".mysqlbin")))


def scan_mysql(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str], *,
                classified: bool = False, trace: Any = None) -> Iterator[Artifact]:
    for e in entries:
        named = is_mysql_file(e)
        if not named and (not classified or e.kind != "file" or not e.allocated or e.size < 4):
            continue
        path = e.path.lower()
        name = path.rsplit("/", 1)[-1]
        before = len(errors), len(getattr(fs, "errors", ()))
        found = False
        try:
            src = FsSource(fs, e.path, e.size)
            if trace is not None:
                trace.record(e, detector="mysql", state="assigned")
            if name.endswith(".err") and not _likely_log(path, name) and src.neighbor("auto.cnf") is None:
                if not classified or src.read(0, 4) != MAGIC:
                    if trace is not None:
                        trace.record(e, detector="mysql", state="skipped", reason="not_mysql_error_log")
                    continue
            for art in _records(src, e.path, errors, iter_lines(fs, e, errors)):
                found = True
                yield art
        except (OSError, ValueError, RuntimeError, LookupError, TypeError, ArithmeticError) as exc:
            errors.append(f"mysql: {e.path}: {exc}")
        if trace is not None:
            if before != (len(errors), len(getattr(fs, "errors", ()))):
                trace.record(e, detector="mysql", state="failed", reason="parser_warning")
            elif found:
                trace.record(e, detector="mysql", state="checked", reason="records_parsed")
            else:
                trace.record(e, detector="mysql", state="assigned", reason="no_confirmed_records")
