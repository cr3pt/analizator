# FILE: src/analizator/preview/sqlite_records.py
"""SQLite record and page decoding from raw bytes (T-051b), for deleted-record recovery.

Everything here reads bytes only (no SQLite library): varints, serial types, table-leaf cells,
freeblock chains. Every length is checked against the region it was read from, so a hostile
page yields fewer records, never an exception that escapes parse_* or an out-of-range read.
"""
from dataclasses import dataclass
from typing import Any

INT_SIZES = {1: 1, 2: 2, 3: 3, 4: 4, 5: 6, 6: 8}
MAX_COLS_RECORD = 2000
LEAF_TABLE, INTERIOR_TABLE = 0x0D, 0x05


@dataclass(frozen=True, slots=True)
class Record:
    rowid: int | None
    values: list[Any]
    offset: int  # within the page
    lost: int = 0  # leading columns whose serial types were overwritten (freeblock header)


def varint(buf: bytes, pos: int, end: int) -> tuple[int, int] | None:
    v = 0
    for i in range(9):
        if pos + i >= end:
            return None
        b = buf[pos + i]
        if i == 8:
            return (v << 8) | b, pos + 9
        v = (v << 7) | (b & 0x7F)
        if b < 0x80:
            return v, pos + i + 1
    return None


def type_size(t: int) -> int | None:
    if t in (0, 8, 9):
        return 0
    if t in INT_SIZES:
        return INT_SIZES[t]
    if t == 7:
        return 8
    if t >= 12:
        return (t - 12) // 2 if t % 2 == 0 else (t - 13) // 2
    return None  # 10, 11 reserved


def _value(t: int, raw: bytes) -> Any:
    if t == 0:
        return None
    if t in (8, 9):
        return t - 8
    if t in INT_SIZES:
        return int.from_bytes(raw, "big", signed=True)
    if t == 7:
        import struct

        return struct.unpack(">d", raw)[0]
    if t % 2 == 0:
        return raw
    return raw.decode("utf-8")  # UnicodeDecodeError = not a record


def serial_types(buf: bytes, pos: int, end: int, count: int | None) -> tuple[list[int], int] | None:
    """count types from pos (count None = until end); None if a type is reserved or cut."""
    types: list[int] = []
    while (pos < end) if count is None else (len(types) < count):
        got = varint(buf, pos, end)
        if got is None or len(types) >= MAX_COLS_RECORD or type_size(got[0]) is None:
            return None
        types.append(got[0])
        pos = got[1]
    return types, pos


def body(buf: bytes, types: list[int], pos: int, end: int) -> tuple[list[Any], int] | None:
    values = []
    for t in types:
        size = type_size(t) or 0
        if pos + size > end:
            return None
        try:
            values.append(_value(t, buf[pos:pos + size]))
        except UnicodeDecodeError:
            return None
        pos += size
    return values, pos


def record(buf: bytes, pos: int, end: int) -> tuple[list[Any], int] | None:
    """A full record (header length, types, body) at pos; (values, end of body)."""
    got = varint(buf, pos, end)
    if got is None or got[0] < 2 or pos + got[0] > end:
        return None
    parsed = serial_types(buf, got[1], pos + got[0], None)
    if parsed is None or parsed[1] != pos + got[0] or not parsed[0]:
        return None
    return body(buf, parsed[0], parsed[1], end)


def cell(buf: bytes, pos: int, end: int, local_max: int) -> tuple[Record, int] | None:
    """Table-leaf cell (payload length, rowid, record); payloads that spill to overflow pages are skipped."""
    plen = varint(buf, pos, end)
    rowid = None if plen is None else varint(buf, plen[1], end)
    if plen is None or rowid is None or not 0 < plen[0] <= local_max or rowid[1] + plen[0] > end:
        return None
    got = record(buf, rowid[1], rowid[1] + plen[0])
    if got is None or got[1] != rowid[1] + plen[0]:
        return None
    rid = rowid[0] - (1 << 64) if rowid[0] >= 1 << 63 else rowid[0]
    return Record(rid, got[0], pos), got[1]


def headless(buf: bytes, pos: int, end: int, ncols: int, lost: int) -> tuple[Record, int] | None:
    """Record whose header length and first `lost` serial types were overwritten by a freeblock header."""
    parsed = serial_types(buf, pos, end, ncols - lost)
    if parsed is None:
        return None
    got = body(buf, parsed[0], parsed[1], end)
    if got is None or all(v is None for v in got[0]):
        return None
    return Record(None, [None] * lost + got[0], pos, lost), got[1]


def page_header(page: bytes, base: int) -> tuple[int, int, int, int, int] | None:
    """(type, first freeblock, cell count, content start, header size) of a b-tree page."""
    if len(page) < base + 8:
        return None
    kind = page[base]
    if kind not in (2, 5, 10, 13):
        return None
    start = int.from_bytes(page[base + 5:base + 7], "big") or 65536
    return (kind, int.from_bytes(page[base + 1:base + 3], "big"), int.from_bytes(page[base + 3:base + 5], "big"),
            start, 8 if kind in (10, 13) else 12)


def cell_pointers(page: bytes, base: int, count: int, header: int) -> list[int]:
    first = base + header
    return [int.from_bytes(page[first + 2 * i:first + 2 * i + 2], "big")
            for i in range(count) if first + 2 * i + 2 <= len(page)]


def freeblocks(page: bytes, first: int) -> list[tuple[int, int]]:
    """(offset, size) of the freeblock chain; stops at loops and blocks outside the page."""
    out: list[tuple[int, int]] = []
    seen: set[int] = set()
    pos = first
    while pos and pos not in seen and pos + 4 <= len(page) and len(out) < 10_000:
        seen.add(pos)
        size = int.from_bytes(page[pos + 2:pos + 4], "big")
        if size < 4 or pos + size > len(page):
            break
        out.append((pos, size))
        pos = int.from_bytes(page[pos:pos + 2], "big")
    return out
