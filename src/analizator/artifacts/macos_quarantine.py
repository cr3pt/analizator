# FILE: src/analizator/artifacts/macos_quarantine.py
"""macOS download provenance (T-015a): com.apple.quarantine / kMDItemWhereFroms xattrs and the
LaunchServices QuarantineEventsV2 database. Everything parsed here comes from evidence (hostile).
"""
import plistlib
import re
import sqlite3
from collections.abc import Iterable, Iterator
from typing import Any

from analizator.artifacts.sqlite_mem import ArtifactDbError, columns, open_bytes, read_all, text
from analizator.contracts.protocols import FileSystem
from analizator.contracts.types import Artifact, FileEntry
from analizator.timeutil import from_cocoa, from_unix_s

MODULE = "macos.quarantine"
XATTR_FS = frozenset({"apfs", "hfs"})
QUARANTINE = "com.apple.quarantine"
WHERE_FROMS = "com.apple.metadata:kMDItemWhereFroms"
EVENTS_DB = re.compile(
    r"^(/Users/[^/]+|/private/var/root|/var/root)/Library/Preferences/"
    r"com\.apple\.LaunchServices\.QuarantineEventsV2$")
_EVENT_COLS = {
    "LSQuarantineEventIdentifier": "event_id", "LSQuarantineAgentName": "agent",
    "LSQuarantineAgentBundleIdentifier": "agent_bundle", "LSQuarantineDataURLString": "data_url",
    "LSQuarantineOriginURLString": "origin_url", "LSQuarantineOriginTitle": "origin_title",
    "LSQuarantineSenderName": "sender", "LSQuarantineSenderAddress": "sender_address",
    "LSQuarantineTypeNumber": "type",
}


def parse_quarantine(value: bytes) -> dict[str, Any] | None:
    """'flags;hex-unix-time;agent;event-uuid' -> fields; None when malformed."""
    parts = value.decode("utf-8", "backslashreplace").rstrip("\x00").split(";")
    if len(parts) < 2:
        return None
    try:
        flags, ts = int(parts[0], 16), int(parts[1], 16)
    except ValueError:
        return None
    return {"flags": flags, "timestamp_ns": from_unix_s(ts),
            "agent": parts[2][:256] if len(parts) > 2 else None,
            "event_id": parts[3][:64] if len(parts) > 3 else None}


def parse_where_froms(value: bytes) -> list[str]:
    try:
        data = plistlib.loads(value)
    except (plistlib.InvalidFileException, ValueError, TypeError, OverflowError):
        return []
    return [s[:2048] for s in data if isinstance(s, str)][:16] if isinstance(data, list) else []


def scan_xattrs(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    if getattr(fs, "fs_type", "") not in XATTR_FS or not hasattr(fs, "xattrs"):
        return
    for e in entries:
        if e.kind != "file" or not e.allocated:
            continue
        try:
            xa = fs.xattrs(e.path)
        except (OSError, ValueError) as exc:
            errors.append(f"{e.path}: xattrs: {exc}")
            continue
        q = parse_quarantine(xa[QUARANTINE]) if QUARANTINE in xa else None
        urls = parse_where_froms(xa[WHERE_FROMS]) if WHERE_FROMS in xa else []
        if q is None and not urls:
            continue
        ts = q.pop("timestamp_ns") if q else e.btime_ns
        yield Artifact(MODULE, "quarantine_xattr", e.path, ts,
                       {**(q or {}), "where_froms": urls, "severity": "info"})


def _events(con: sqlite3.Connection, db_path: str) -> Iterator[Artifact]:
    cols = columns(con, "LSQuarantineEvent")
    if "LSQuarantineTimeStamp" not in cols:
        raise ArtifactDbError("LSQuarantineEvent table missing")
    picked = [c for c in _EVENT_COLS if c in cols]
    q = f"SELECT LSQuarantineTimeStamp AS ts, {', '.join(picked)} FROM LSQuarantineEvent"
    for row in con.execute(q):
        ts = row["ts"]
        data: dict[str, object] = {_EVENT_COLS[c]: text(row[c]) for c in picked}
        data["severity"] = "info"
        yield Artifact(MODULE, "quarantine_event", db_path,
                       from_cocoa(ts) if isinstance(ts, int | float) else None, data)


def scan_events_db(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    for e in entries:
        if e.kind != "file" or not e.allocated or not EVENTS_DB.match(e.path):
            continue
        try:
            con = open_bytes(read_all(fs, e.path, e.size))
        except (OSError, ArtifactDbError) as exc:
            errors.append(f"{e.path}: {exc}")
            continue
        try:
            yield from _events(con, e.path)
        except (sqlite3.Error, ArtifactDbError) as exc:
            errors.append(f"{e.path}: {exc}")
        finally:
            con.close()
