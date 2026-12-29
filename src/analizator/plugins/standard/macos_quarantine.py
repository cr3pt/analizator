# FILE: src/analizator/plugins/standard/macos_quarantine.py
"""Download provenance. macOS (T-015a): com.apple.quarantine / kMDItemWhereFroms xattrs and the
LaunchServices QuarantineEventsV2 database. Linux (T-031c): user.xdg.origin.url / user.xdg.referrer.url
xattrs (freedesktop "Common Extended Attributes", set by Chromium, Firefox, wget, curl --xattr) on
ext2/3/4, module "linux.origin". Everything parsed here comes from evidence (hostile).
"""
import plistlib
import re
import sqlite3
from collections.abc import Iterable, Iterator
from typing import Any

from analizator.artifacts.sqlite_evidence import open_evidence
from analizator.artifacts.sqlite_mem import ArtifactDbError, QueryDb, columns, text
from analizator.contracts.protocols import FileSystem
from analizator.contracts.types import Artifact, FileEntry
from analizator.timeutil import from_cocoa, from_unix_s

MODULE = "macos.quarantine"
XATTR_FS = frozenset({"apfs", "hfs"})
XDG_FS = frozenset({"ext2", "ext3", "ext4"})
XDG = {"user.xdg.origin.url": "origin_url", "user.xdg.referrer.url": "referrer_url",
       "user.xdg.origin.email.from": "email_from", "user.xdg.origin.email.subject": "email_subject"}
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


def _xdg(e: FileEntry, xa: dict[str, bytes]) -> Artifact | None:
    data: dict[str, object] = {k: xa[x][:2048].decode("utf-8", "backslashreplace").rstrip("\x00")
                               for x, k in XDG.items() if x in xa}
    if not data:
        return None
    return Artifact("linux.origin", "xdg_origin_xattr", e.path, e.mtime_ns, {**data, "severity": "info"})


def _xattr_kind(fs: FileSystem) -> str:
    fs_type = getattr(fs, "fs_type", "")
    return fs_type if fs_type in XATTR_FS | XDG_FS and hasattr(fs, "xattrs") else ""


def _xattr(fs: FileSystem, entry: FileEntry, fs_type: str, errors: list[str]) -> Artifact | None:
    try:
        xa = fs.xattrs(entry.path)
    except (OSError, ValueError) as exc:
        errors.append(f"{entry.path}: xattrs: {exc}")
        return None
    if fs_type in XDG_FS:
        return _xdg(entry, xa)
    q = parse_quarantine(xa[QUARANTINE]) if QUARANTINE in xa else None
    urls = parse_where_froms(xa[WHERE_FROMS]) if WHERE_FROMS in xa else []
    if q is None and not urls:
        return None
    ts = q.pop("timestamp_ns") if q else entry.btime_ns
    return Artifact(MODULE, "quarantine_xattr", entry.path, ts,
                    {**(q or {}), "where_froms": urls, "severity": "info"})


def scan_xattrs(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    if not (fs_type := _xattr_kind(fs)):
        return
    for entry in entries:
        if entry.kind == "file" and entry.allocated and (art := _xattr(fs, entry, fs_type, errors)) is not None:
            yield art


def _events(con: QueryDb, db_path: str) -> Iterator[Artifact]:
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


def _events_file(fs: FileSystem, entry: FileEntry, errors: list[str]) -> Iterator[Artifact]:
    try:
        con = open_evidence(fs, entry, errors)
    except (OSError, ArtifactDbError) as exc:
        errors.append(f"{entry.path}: {exc}")
        return
    try:
        yield from _events(con, entry.path)
    except (sqlite3.Error, ArtifactDbError) as exc:
        errors.append(f"{entry.path}: {exc}")
    finally:
        con.close()


def scan_events_db(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    for entry in entries:
        if entry.kind == "file" and entry.allocated and EVENTS_DB.match(entry.path):
            yield from _events_file(fs, entry, errors)


def scan_quarantine(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    """Recover both provenance sources in one pass, including a one-shot catalog feed."""
    fs_type = _xattr_kind(fs)
    for entry in entries:
        if entry.kind != "file" or not entry.allocated:
            continue
        if EVENTS_DB.match(entry.path):
            yield from _events_file(fs, entry, errors)
        if fs_type and (art := _xattr(fs, entry, fs_type, errors)) is not None:
            yield art
