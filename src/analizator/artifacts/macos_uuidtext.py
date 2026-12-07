# FILE: src/analizator/artifacts/macos_uuidtext.py
"""Format string files of the Unified Logs (T-016d2): uuidtext and Shared-Cache Strings (dsc).

uuidtext (/private/var/db/uuidtext/XX/<30 hex>): signature 0x66778899, u32 major, u32 minor,
u32 count, count x (u32 range start, u32 size), then the ranges' strings back to back, then the
image path. dsc (/private/var/db/uuidtext/dsc/<32 hex>): "hcsd", u16 major, u16 minor, u32 ranges,
u32 uuids; range v1 = u32 uuid index, u32 offset, u32 data offset, u32 size; v2 = u64 offset,
u32 data offset, u32 size, u64 uuid index; uuid v1 = u32 text offset, u32 size, uuid, u32 path
offset; v2 = u64 text offset, u32 size, uuid, u32 path offset.
Ported from mandiant/macos-UnifiedLogs (Apache-2.0) src/uuidtext.rs, src/dsc.rs.
"""
import bisect
import struct
import uuid
from dataclasses import dataclass

UUIDTEXT_MAGIC = 0x66778899
MAX_ENTRIES = 1 << 20


def _cstr(b: bytes) -> str:
    return b.split(b"\x00", 1)[0].decode("utf-8", "backslashreplace")


class UuidText:
    def __init__(self, data: bytes) -> None:
        magic, _major, _minor, n = struct.unpack_from("<IIII", data, 0)
        if magic != UUIDTEXT_MAGIC or n > MAX_ENTRIES:
            raise ValueError("not a uuidtext file")
        self.entries = [struct.unpack_from("<II", data, 16 + 8 * i) for i in range(n)]
        self.footer = data[16 + 8 * n:]
        total = sum(size for _, size in self.entries)
        self.image_path = _cstr(self.footer[total:]) if len(self.footer) > total else None

    def format_string(self, offset: int) -> str | None:
        pos = 0
        for start, size in self.entries:
            local = offset - start
            if 0 <= local <= size and pos + local < len(self.footer):
                return _cstr(self.footer[pos + local:])
            pos += size
        return None


@dataclass(frozen=True, slots=True)
class DscHit:
    format_string: str
    library_path: str
    library_uuid: str


class Dsc:
    def __init__(self, data: bytes) -> None:
        if data[:4] != b"hcsd":
            raise ValueError("not a dsc file")
        major, _minor, n_ranges, n_uuids = struct.unpack_from("<HHII", data, 4)
        if n_ranges > MAX_ENTRIES or n_uuids > MAX_ENTRIES:
            raise ValueError("dsc counts too large")
        pos, self.ranges = 16, []
        for _ in range(n_ranges):
            if major >= 2:
                off, doff, size, ui = struct.unpack_from("<QIIQ", data, pos)
                pos += 24
            else:
                ui, off, doff, size = struct.unpack_from("<IIII", data, pos)
                pos += 16
            self.ranges.append((off, size, ui, doff))
        self.uuids = []
        for _ in range(n_uuids):
            if major >= 2:
                _text, _size, ub, path_off = struct.unpack_from("<QI16sI", data, pos)
                pos += 32
            else:
                _text, _size, ub, path_off = struct.unpack_from("<II16sI", data, pos)
                pos += 28
            self.uuids.append((str(uuid.UUID(bytes=ub)).upper(), _cstr(data[path_off:])))
        self._data = data  # ranges point into it: dsc files can be ~100 MB, so no copies
        self._segments = _segments(self.ranges)
        self._starts = [s for s, _, _ in self._segments]

    def format_string(self, offset: int) -> DscHit | None:
        i = bisect.bisect_right(self._starts, offset) - 1
        if i < 0 or offset >= self._segments[i][1]:
            return None
        start, size, ui, doff = self.ranges[self._segments[i][2]]
        lo, hi = doff + offset - start, min(doff + size, len(self._data))
        if ui >= len(self.uuids) or lo >= hi:
            return None
        end = self._data.find(b"\x00", lo, hi)
        u, path = self.uuids[ui]
        return DscHit(self._data[lo:end if end >= 0 else hi].decode("utf-8", "backslashreplace"), path, u)

    def fallback_library(self) -> tuple[str, str] | None:
        if not self.ranges or self.ranges[0][2] >= len(self.uuids):
            return None
        u, path = self.uuids[self.ranges[0][2]]
        return path, u


def _segments(ranges: list[tuple[int, int, int, int]]) -> list[tuple[int, int, int]]:
    """Non-overlapping (start, end, range index); where ranges overlap the lowest index wins."""
    bounds = sorted(b for i, (off, size, _, _) in enumerate(ranges) if size
                    for b in ((off, 1, i), (off + size, 0, i)))
    active: set[int] = set()
    out: list[tuple[int, int, int]] = []
    for k, (at, starts, i) in enumerate(bounds):
        (active.add if starts else active.discard)(i)
        if k + 1 == len(bounds) or bounds[k + 1][0] == at or not active:
            continue
        nxt, owner = bounds[k + 1][0], min(active)
        if out and out[-1][2] == owner and out[-1][1] == at:
            out[-1] = (out[-1][0], nxt, owner)
        else:
            out.append((at, nxt, owner))
    return out
