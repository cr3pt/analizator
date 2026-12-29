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

from analizator.artifacts.unix_log_stream import blocks
from analizator.contracts.types import Artifact, FileEntry

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MODULE = "macos.fsevents"
MAX_PLAIN = 64 << 20  # bounded in-memory helper, not used by the scan
PATH_BYTES = 64 << 10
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



class _Stream:
    def __init__(self, chunks: Iterable[bytes]) -> None:
        self.chunks = iter(chunks)
        self.data = b""
        self.i = self.offset = 0

    def _available(self) -> bool:
        while self.i == len(self.data):
            self.data = next(self.chunks, b"")
            self.i = 0
            if not self.data:
                return False
        return True

    def take(self, n: int, *, eof: bool = False) -> bytes:
        out = bytearray()
        while len(out) < n and self._available():
            count = min(n - len(out), len(self.data) - self.i)
            out.extend(self.data[self.i:self.i + count])
            self.i += count
            self.offset += count
        if len(out) != n and (out or not eof):
            raise FsEventsError(f"truncated FSEvents structure ending at decompressed byte {self.offset}")
        return bytes(out)

    def path(self, end: int) -> tuple[str, bool]:
        data = bytearray()
        start = self.offset
        clipped = False
        while self.offset < end and self._available():
            stop = min(len(self.data), self.i + end - self.offset)
            nul = self.data.find(b"\0", self.i, stop)
            length = (nul if nul >= 0 else stop) - self.i
            keep = min(length, PATH_BYTES - len(data))
            data.extend(self.data[self.i:self.i + keep])
            clipped |= keep < length
            advance = length + (nul >= 0)
            self.i += advance
            self.offset += advance
            if nul >= 0:
                return "/" + data.decode("utf-8", "replace").lstrip("/"), clipped
        raise FsEventsError(f"unterminated FSEvents path at decompressed byte {start}")


def stream_records(chunks: Iterable[bytes]) -> Iterator[dict[str, Any]]:
    data = _Stream(chunks)
    while head := data.take(12, eof=True):
        pos = data.offset - 12
        magic, size = head[:4], struct.unpack_from("<I", head, 8)[0]
        if magic not in _TAIL or size < 12:
            raise FsEventsError(f"invalid FSEvents page at decompressed byte {pos}")
        end, tail = pos + size, _TAIL[magic]
        while data.offset < end:
            offset = data.offset
            path, clipped = data.path(end - tail)
            raw = data.take(tail)
            event_id, flags = struct.unpack_from("<QI", raw, 0)
            rec: dict[str, Any] = {"path": path, "event_id": event_id, "flags": flags, "flag_names": flag_names(flags),
                                   "version": int(magic[:1]), "source_offset": offset}
            if clipped:
                rec["path_truncated"] = True
            if tail >= 20:
                rec["node_id"] = struct.unpack_from("<Q", raw, 12)[0]
            yield rec

def scan_fsevents(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str] | None = None) -> Iterator[Artifact]:
    for e in entries:
        if not _FILE.search(e.path) or e.kind != "file" or not e.allocated or e.size == 0:
            continue
        n = 0
        try:
            for rec in stream_records(blocks(fs, e, force_gzip=True)):
                if rec.get("path_truncated") and errors is not None:
                    errors.append(f"{e.path}: path field truncated at decompressed byte {rec['source_offset']}")
                yield Artifact(MODULE, "fsevent", e.path, e.mtime_ns,
                               {"severity": "info", "time_source": "log_file_mtime", **rec})
                n += 1
        except (OSError, EOFError, FsEventsError, zlib.error) as exc:
            if errors is not None:
                context = "gzip: " if isinstance(exc, (EOFError, zlib.error)) else ""
                errors.append(f"{e.path}: {context}{exc} (after {n} records)")
