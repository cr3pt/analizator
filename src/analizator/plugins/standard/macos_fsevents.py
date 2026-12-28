# FILE: src/analizator/plugins/standard/macos_fsevents.py
"""FSEvents (.fseventsd) log parser (T-016a): gzip files of "1SLD"/"2SLD"/"3SLD" pages.

Page: magic(4), reserved(4), page size u32 LE (including the 12-byte header). Record:
path NUL-terminated, event id u64, flags u32, + node id u64 (v2, v3), + extra u32 (v3).
Records carry no time: artifacts are stamped with the log file's mtime (time_source says so).
Flag names follow FSEventsParser's on-disk mask (not the FSEventStream API values) and are
unvalidated on real macOS images; the raw value is always kept.
"""
import re
import struct
import zlib
from collections.abc import Iterable, Iterator
from typing import TYPE_CHECKING, Any

from analizator.contracts.types import Artifact, FileEntry

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MODULE = "macos.fsevents"
MAX_GZ = 16 << 20
MAX_PLAIN = 64 << 20
MAX_RECORDS = 1_000_000
_FILE = re.compile(r"/\.fseventsd/([0-9a-fA-F]{16})$")
_TAIL = {b"1SLD": 12, b"2SLD": 20, b"3SLD": 24}
# Bit = 1 << FSE_* constant from sys/fsevents.h, plus item-type bits (libyal/dtformats "MacOS File
# System Events Disk Log Stream format"); checked against .fseventsd files written by macOS 12.
FLAGS = {0x1: "Created", 0x2: "Removed", 0x4: "InodeMetadataModified", 0x8: "Renamed", 0x10: "Modified",
         0x20: "Exchange", 0x40: "FinderInfoModified", 0x80: "DirectoryCreated", 0x100: "PermissionChanged",
         0x200: "ExtendedAttributeModified", 0x400: "ExtendedAttributeRemoved", 0x800: "DocumentCreated",
         0x1000: "DocumentRevision", 0x2000: "UnmountPending", 0x4000: "ItemCloned", 0x10000: "NotificationClone",
         0x20000: "TruncatedPath", 0x40000: "RemoteDirectoryEvent", 0x80000: "LastHardLinkRemoved",
         0x100000: "IsHardLink", 0x400000: "IsSymbolicLink", 0x800000: "IsFile", 0x1000000: "IsDirectory",
         0x2000000: "Mount", 0x4000000: "Unmount", 0x20000000: "EndOfTransaction"}


class FsEventsError(ValueError):
    pass


def gunzip(raw: bytes, limit: int = MAX_PLAIN) -> bytes:
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        out = d.decompress(raw, limit)
    except zlib.error as exc:
        raise FsEventsError(f"gzip: {exc}") from exc
    if d.unconsumed_tail:
        raise FsEventsError(f"decompressed data larger than {limit} bytes")
    return out


def flag_names(flags: int) -> list[str]:
    return [n for b, n in FLAGS.items() if flags & b]


def records(data: bytes) -> Iterator[dict[str, Any]]:
    pos = 0
    while pos + 12 <= len(data):
        magic = data[pos : pos + 4]
        if magic not in _TAIL:
            raise FsEventsError(f"bad page magic {magic!r} at {pos}")
        size = struct.unpack_from("<I", data, pos + 8)[0]
        end = pos + size
        if size < 12 or end > len(data):
            raise FsEventsError(f"bad page size {size} at {pos}")
        yield from _page(data, pos + 12, end, magic)
        pos = end


def _page(data: bytes, pos: int, end: int, magic: bytes) -> Iterator[dict[str, Any]]:
    tail = _TAIL[magic]
    while pos < end:
        nul = data.find(b"\x00", pos, end)
        if nul < 0 or nul + 1 + tail > end:
            raise FsEventsError(f"truncated record at {pos}")
        path = data[pos:nul].decode("utf-8", "replace")
        event_id, flags = struct.unpack_from("<QI", data, nul + 1)
        rec: dict[str, Any] = {"path": "/" + path.lstrip("/"), "event_id": event_id, "flags": flags,
                               "flag_names": flag_names(flags), "version": int(magic[:1])}
        if tail >= 20:
            rec["node_id"] = struct.unpack_from("<Q", data, nul + 13)[0]
        yield rec
        pos = nul + 1 + tail


def scan_fsevents(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str] | None = None) -> Iterator[Artifact]:
    total = 0
    for e in entries:
        if not _FILE.search(e.path) or e.kind != "file" or not e.allocated or e.size == 0:
            continue
        try:
            if e.size > MAX_GZ:
                raise OSError(f"FSEvents file larger than {MAX_GZ} bytes, skipped")
            data = gunzip(fs.read(e.path, 0, e.size))
        except (OSError, FsEventsError) as exc:
            if errors is not None:
                errors.append(f"{e.path}: {exc}")
            continue
        n = 0
        try:
            for rec in records(data):
                if total >= MAX_RECORDS:
                    raise FsEventsError(f"more than {MAX_RECORDS} records in total, rest skipped")
                yield Artifact(MODULE, "fsevent", e.path, e.mtime_ns,
                               {"severity": "info", "time_source": "log_file_mtime", **rec})
                n += 1
                total += 1
        except FsEventsError as exc:
            if errors is not None:
                errors.append(f"{e.path}: {exc} (after {n} records)")
            if total >= MAX_RECORDS:
                return
