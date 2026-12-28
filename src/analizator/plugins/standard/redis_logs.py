"""Bounded, read-only parsing of Redis file logs (including Sentinel).

Log format: https://github.com/redis/redis/blob/unstable/src/server.c
Selection is limited to known install paths. Source message bodies are never saved.
"""
import re
from collections.abc import Iterable, Iterator
from datetime import datetime
from typing import TYPE_CHECKING

from analizator.contracts.types import Artifact, FileEntry
from analizator.plugins.standard.log_lines import iter_lines

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MODULE = "server.redis"
MAX_EVENTS_PER_FILE = 200_000
_PATH = re.compile(
    r"(?:(?:/private)?/var/log/redis/(?:redis(?:-server|-sentinel)?|sentinel)"
    r"|(?:/opt/homebrew|/usr/local)?/var/log/redis)\.log"
    r"(?:[.-][0-9]{1,14})?(?:\.gz|\.bz2)?",
    re.ASCII | re.IGNORECASE,
)
_PREFIX = re.compile(
    r"(?P<pid>[0-9]{1,10}):(?P<role>[MSCX]) "
    r"(?P<day>[0-9]{2}) (?P<month>[A-Za-z]{3}) (?P<year>[0-9]{4}) "
    r"(?P<clock>[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}) (?P<level>[.*#-]) ",
    re.ASCII,
)
_MONTHS = {month: i for i, month in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
_ROLES = {"M": "primary", "S": "replica", "C": "child", "X": "sentinel"}
_LEVELS = {".": "debug", "-": "verbose", "*": "notice", "#": "warning"}
_CLASSES = (
    (("Redis is starting", "Redis version=", "Running mode="), "startup"),
    (("Ready to accept connections",), "ready"),
    (("User requested shutdown", "Redis is now ready to exit"), "shutdown"),
    (("Background saving started", "Background saving terminated", "DB saved on disk",
      "Background append only file rewriting", "Background AOF rewrite"), "persistence"),
    (("Connecting to MASTER ", "MASTER <-> REPLICA sync", "REPLICAOF ", "MASTER MODE enabled"), "replication"),
    (("+sdown ", "-sdown ", "+odown ", "-odown "), "sentinel_availability"),
    (("+switch-master ", "+try-failover ", "+failover-end "), "sentinel_failover"),
)


def is_redis_log(entry: FileEntry) -> bool:
    return entry.kind == "file" and entry.allocated and entry.size > 0 and bool(_PATH.fullmatch(entry.path))


def _event(line: str) -> dict[str, object] | None:
    match = _PREFIX.match(line)
    if match is None or "\0" in line:
        return None
    month = _MONTHS.get(match["month"].title())
    pid = int(match["pid"])
    if month is None or not 1 <= pid <= (1 << 31) - 1:
        return None
    wall = f'{match["year"]}-{month:02d}-{match["day"]}T{match["clock"]}'
    try:
        # Redis writes local wall time without a zone; never use the examiner's clock.
        datetime.fromisoformat(wall)
    except ValueError:
        return None
    role, level = _ROLES[match["role"]], _LEVELS[match["level"]]
    message = line[match.end():].lstrip("* ")
    category = "log"
    for starts, label in _CLASSES:
        if message.startswith(starts) and (not label.startswith("sentinel_") or role == "sentinel"):
            category = label
            break
    return {"pid": pid, "role": role, "server_level": level, "event": category,
            "source_time": wall, "timestamp_basis": "unknown_zone", "severity": "info"}


def scan(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    for entry in entries:
        if not is_redis_log(entry):
            continue
        count = 0
        nonblank = False
        for line_no, line in iter_lines(fs, entry, errors):
            nonblank = nonblank or bool(line.strip())
            if (data := _event(line)) is None:
                continue
            if count >= MAX_EVENTS_PER_FILE:
                errors.append(f"{entry.path[:400]}: Redis log event limit reached")
                break
            count += 1
            yield Artifact(MODULE, "redis_event", entry.path, None, {**data, "line": line_no})
        if nonblank and not count:
            errors.append(f"{entry.path[:400]}: no supported Redis log records found")
