# FILE: src/analizator/preview/ese_record.py
"""ESE records (T-051c): catalog (MSysObjects), column values, long values, compression.

A record has fixed columns (ids 1-127, sizes from the catalog), variable columns (128-255, a
size array) and tagged columns (256+, an offset array with per-value flags). Values are decoded
by column type; unknown or damaged values become hex, never an exception.
"""
import struct
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from analizator.preview.ese_lzx import lzxpress_plain

CATALOG_ROOT = 4
FIXED_SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 4, 7: 8, 8: 8, 14: 4, 15: 8, 16: 16, 17: 2}
TEXT_TYPES = (10, 12)
TAG_COMPRESSED, TAG_LONG_VALUE, TAG_MULTI = 0x02, 0x04, 0x08
MAX_VALUE = 8 << 20  # below the in-memory copy's SQLITE_LIMIT_LENGTH (16 MiB)
OLE_EPOCH = datetime(1899, 12, 30, tzinfo=UTC)


@dataclass
class Column:
    id: int
    name: str
    type: int
    size: int
    codepage: int


@dataclass
class Table:
    name: str
    fdp: int
    columns: list[Column] = field(default_factory=list)
    lv_fdp: int = 0


def fields(data: bytes, big: bool) -> dict[int, tuple[bytes, int]]:
    """Variable and tagged values of one record: {column id: (bytes, tagged flags)}; fixed: fixed_values()."""
    out: dict[int, tuple[bytes, int]] = {}
    if len(data) < 4:
        return out
    last_var, var_off = data[1], struct.unpack_from("<H", data, 2)[0]
    nvar = max(0, last_var - 127)
    base = var_off + 2 * nvar
    prev = 0
    for i in range(nvar):
        if var_off + 2 * i + 2 > len(data):
            break
        size, = struct.unpack_from("<H", data, var_off + 2 * i)
        end = size & 0x7FFF
        if not size & 0x8000 and base + end <= len(data) and end >= prev:
            out[128 + i] = (data[base + prev:base + end], 0)
        prev = end if not size & 0x8000 else prev
    tag_start = base + prev
    out.update(_tagged(data, tag_start, big))
    return out


def _tagged(data: bytes, start: int, big: bool) -> dict[int, tuple[bytes, int]]:
    out: dict[int, tuple[bytes, int]] = {}
    if start + 4 > len(data):
        return out
    mask = 0x7FFF if big else 0x3FFF
    first = struct.unpack_from("<H", data, start + 2)[0] & mask
    count = min(first // 4, (len(data) - start) // 4)
    entries = [struct.unpack_from("<HH", data, start + 4 * i) for i in range(count)]
    for i, (cid, off) in enumerate(entries):
        begin = start + (off & mask)
        end = start + (entries[i + 1][1] & mask) if i + 1 < count else len(data)
        if not begin <= end <= len(data):
            continue
        value, flags = data[begin:end], 0
        if (big or off & 0x4000) and value:
            flags, value = value[0], value[1:]
        out[cid] = (value, flags)
    return out


def fixed_values(data: bytes, columns: list[Column]) -> dict[int, bytes]:
    last_fixed = data[0] if data else 0
    out, pos = {}, 4
    for c in sorted((c for c in columns if c.id <= 127), key=lambda c: c.id):
        if c.id > last_fixed:
            break
        size = FIXED_SIZES.get(c.type, c.size) or c.size
        if pos + size > len(data):
            break
        out[c.id] = data[pos:pos + size]
        pos += size
    nbits = (last_fixed + 7) // 8
    bitmap = data[pos:pos + nbits]
    return {cid: v for cid, v in out.items() if not (len(bitmap) > (cid - 1) // 8 and
                                                    bitmap[(cid - 1) // 8] >> ((cid - 1) % 8) & 1)}


def decompress(raw: bytes) -> bytes:
    if not raw:
        return raw
    if raw[0] == 0x18:
        if len(raw) < 3:
            raise ValueError("short LZXPRESS value")
        size, = struct.unpack_from("<H", raw, 1)
        return lzxpress_plain(raw[3:], size)
    out, acc, bits = bytearray(), 0, 0
    for b in raw[1:]:
        acc |= b << bits
        bits += 8
        while bits >= 7:
            out.append(acc & 0x7F)
            acc >>= 7
            bits -= 7
    return bytes(out)


def _text(raw: bytes, codepage: int, compressed_lead: int | None) -> str:
    utf16 = codepage == 1200 and len(raw) % 2 == 0
    if compressed_lead is not None:
        utf16 = len(raw) % 2 == 0 and (compressed_lead == 0x18 or not compressed_lead & 0x10)
    if utf16:
        try:
            return raw.decode("utf-16-le").rstrip("\x00")
        except UnicodeDecodeError:
            pass
    return raw.decode("cp1252" if codepage not in (65001, 1200) else "utf-8", errors="replace").rstrip("\x00")


def convert(c: Column, raw: bytes, compressed_lead: int | None = None) -> Any:
    t = c.type
    fmt = {1: "<B", 2: "<B", 3: "<h", 4: "<i", 5: "<q", 6: "<f", 7: "<d", 14: "<I", 15: "<q", 17: "<H"}.get(t)
    if fmt and len(raw) == struct.calcsize(fmt):
        return struct.unpack(fmt, raw)[0]
    if t == 8 and len(raw) == 8:
        return ole_date(struct.unpack("<d", raw)[0])
    if t == 16 and len(raw) == 16:
        return str(uuid.UUID(bytes_le=raw))
    if t in TEXT_TYPES:
        return _text(raw, c.codepage, compressed_lead)
    return raw


def ole_date(days: float) -> str | float:
    """JET_coltypDateTime: OLE Automation date (days since 1899-12-30), shown as UTC ISO 8601."""
    try:
        return (OLE_EPOCH + timedelta(days=days)).isoformat().replace("+00:00", "Z")
    except (OverflowError, ValueError):
        return days
