# FILE: src/analizator/preview/myisam.py
"""MyISAM data files (.MYD, T-061c) with the column layout of the table's .frm.

Static rows (ROW_FORMAT=FIXED): the server row buffer as is; a deleted row keeps its bytes
after the 1-byte marker and the 6-byte link, so later columns are recovered. Dynamic rows:
blocks of types 1-13 (one record may be split across linked blocks), packed fields
(MariaDB ha_myisam.cc table2myisam / mi_dynrec.c); deleted blocks (type 0) are counted.
"""
from collections.abc import Iterator
from typing import Any

from analizator.preview import blocks
from analizator.preview.innodb_rows import LIVE, Row
from analizator.preview.innodb_types import decode
from analizator.preview.mysql_charsets import width
from analizator.preview.mysql_schema import Column, Table, fixed_size
from analizator.preview.plugin import Source

MAX_FILE = 1 << 30
LINK = 6  # myisam_data_pointer_size default
# block type -> (header bytes, rec_len bytes, data_len bytes, has unused byte, has next pointer)
BLOCKS = {1: (3, 2, 0, False, False), 2: (4, 3, 0, False, False), 3: (4, 2, 0, True, False),
          4: (5, 3, 0, True, False), 5: (13, 2, 2, False, True), 6: (15, 3, 3, False, True),
          7: (3, 0, 2, False, False), 8: (4, 0, 3, False, False), 9: (4, 0, 2, True, False),
          10: (5, 0, 3, True, False), 11: (11, 0, 2, False, True), 12: (12, 0, 3, False, True),
          13: (16, 4, 3, False, True)}
LE_TYPES = frozenset({"tinyint", "smallint", "mediumint", "int", "bigint", "date", "enum", "set"})


def _pack(c: Column) -> int:
    """Bytes of a column in the server row buffer (MySQL record[0] format)."""
    if c.type in ("blob", "text", "json", "geometry"):
        n = c.length
        return (1 if n <= 0xFF else 2 if n <= 0xFFFF else 3 if n <= 0xFFFFFF else 4) + 8
    if c.type in ("varchar", "varbinary"):
        return c.length + (1 if c.length < 256 else 2)
    mn, mx = width(c.charset)
    return fixed_size(c, mn, mx, False)


def buffer_layout(t: Table) -> None:
    """Offsets of the row buffer for a definition without them (MySQL 8 .sdi): null bytes
    (bit 0 = deleted marker unless PACK_RECORD), then the columns in order."""
    cols = [c for c in t.columns if not c.system]
    if not cols or all(c.rec_offset >= 0 for c in cols):
        return
    nullable = sum(1 for c in cols if c.nullable)
    pos = (nullable + (0 if t.pack_record else 1) + 7) // 8
    for c in cols:
        c.rec_offset = pos
        pos += _pack(c)
    t.reclength = pos


def _layout(t: Table) -> list[tuple[int, Column, int]]:
    """(column index, column, pack length) in row-buffer order, from .frm offsets."""
    cols = sorted((c.rec_offset, i) for i, c in enumerate(t.columns) if not c.system and c.rec_offset >= 0)
    out = []
    for k, (off, i) in enumerate(cols):
        end = cols[k + 1][0] if k + 1 < len(cols) else t.reclength
        out.append((i, t.columns[i], max(0, end - off)))
    return out


def _value(c: Column, raw: bytes, pack: int) -> Any:
    """Row-buffer bytes -> value (integers, DATE, ENUM, SET are little-endian here)."""
    if c.type in ("varchar", "varbinary"):
        n = 1 if pack - 1 < 256 else 2
        size = int.from_bytes(raw[:n], "little")
        return decode(c, raw[n:n + size])
    if c.type in ("blob", "text", "json", "geometry"):
        return None  # the row buffer holds a pointer; dynamic rows carry the data
    if c.type in LE_TYPES:
        b = raw[::-1]
        if c.type in ("tinyint", "smallint", "mediumint", "int", "bigint") and not c.unsigned:
            b = bytes([b[0] ^ 0x80]) + b[1:]  # two's complement -> InnoDB order for decode()
        elif c.type == "date":
            b = bytes([b[0] ^ 0x80]) + b[1:]
        return decode(c, b)
    return decode(c, raw)


def _nulls(t: Table) -> dict[int, int]:
    """Null bit number of each nullable column (bit 0 is the deleted marker of static rows)."""
    bit, out = (0 if t.pack_record else 1), {}
    for i, c in enumerate(t.columns):
        if c.nullable and not c.system:
            out[i] = bit
            bit += 1
    return out


def _static(data: bytes, t: Table) -> Iterator[Row]:
    lay, nulls = _layout(t), _nulls(t)
    size = t.reclength
    for pos in range(0, len(data) - size + 1, size):
        rec = data[pos:pos + size]
        deleted = rec[0] == 0
        vals: list[Any] = [None] * len(t.columns)
        for i, c, pack in lay:
            if deleted and c.rec_offset < 1 + LINK:
                continue  # overwritten by the deleted-row link
            bit = nulls.get(i)
            if not deleted and bit is not None and rec[bit // 8] & (1 << (bit % 8)):
                continue
            vals[i] = _value(c, rec[c.rec_offset:c.rec_offset + pack], pack)
        yield Row("deleted (static row)" if deleted else LIVE, 0, pos, vals)


def _kind(c: Column, pack: int) -> str:
    if c.type in ("blob", "text", "json", "geometry"):
        return "blob"
    if c.type in ("varchar", "varbinary"):
        return "varchar"
    if c.type in ("timestamp_old",):
        return "normal"
    if c.type == "timestamp":
        return "prespace"
    if c.type in ("decimal", "decimal_old", "char", "binary", "varchar", "enum"):
        return "normal" if pack <= 3 else ("endspace" if c.type in ("char", "binary") else "prespace")
    return "zero"


def _unpack(rec: bytes, t: Table) -> list[Any]:
    lay, nulls = _layout(t), _nulls(t)
    first = min((c.rec_offset for _i, c, _p in lay), default=0)
    kinds = [_kind(c, p) for _i, c, p in lay]
    nbits = sum(1 for k in kinds if k not in ("normal", "varchar"))
    flags, pos = rec[:(nbits + 7) // 8], (nbits + 7) // 8
    nullmap, pos = rec[pos:pos + first], pos + first
    vals: list[Any] = [None] * len(t.columns)
    bit = 0
    for (i, c, pack), kind in zip(lay, kinds, strict=True):
        empty = False
        if kind not in ("normal", "varchar"):
            empty = bool(flags[bit // 8] & (1 << (bit % 8))) if bit // 8 < len(flags) else False
            bit += 1
        raw, pos = _field(rec, pos, kind, pack, empty)
        nb = nulls.get(i)
        if nb is not None and nb // 8 < len(nullmap) and nullmap[nb // 8] & (1 << (nb % 8)):
            continue
        if kind == "blob":
            vals[i] = decode(c, raw)
        elif kind == "varchar":
            vals[i] = decode(c, raw)
        else:
            vals[i] = _value(c, raw, pack)
    return vals


def _field(rec: bytes, pos: int, kind: str, pack: int, empty: bool) -> tuple[bytes, int]:
    if kind == "normal":
        return rec[pos:pos + pack], pos + pack
    if kind == "varchar":
        if pack - 1 < 256:
            n, pos = rec[pos], pos + 1
        elif rec[pos] == 255:
            n, pos = int.from_bytes(rec[pos + 1:pos + 3], "big"), pos + 3
        else:
            n, pos = rec[pos], pos + 1
        return rec[pos:pos + n], pos + n
    if kind == "blob":
        if empty:
            return b"", pos
        nlen = pack - 8
        n = int.from_bytes(rec[pos:pos + nlen], "little")
        return rec[pos + nlen:pos + nlen + n], pos + nlen + n
    if kind == "zero":
        return (b"\x00" * pack, pos) if empty else (rec[pos:pos + pack], pos + pack)
    if not empty:  # endspace / prespace stored whole
        return rec[pos:pos + pack], pos + pack
    if pack > 255 and rec[pos] & 0x80:
        n, pos = (rec[pos] & 0x7F) + (rec[pos + 1] << 7), pos + 2
    else:
        n, pos = rec[pos], pos + 1
    body = rec[pos:pos + n]
    pad = b" " * max(0, pack - n)
    return (body + pad if kind == "endspace" else pad + body), pos + n


def _dynamic(data: bytes, t: Table, found: list[dict[str, str]]) -> Iterator[Row]:
    pos, deleted, deleted_bytes = 0, 0, 0
    while pos + 3 <= len(data):
        kind = data[pos]
        if kind == 0:
            size = int.from_bytes(data[pos + 1:pos + 4], "big")
            deleted, deleted_bytes = deleted + 1, deleted_bytes + size
            pos += max(20, size)
            continue
        spec = BLOCKS.get(kind)
        if spec is None:
            break
        rec, length = _assemble(data, pos, kind)
        if rec is not None and kind in (1, 2, 3, 4, 5, 6, 13):
            try:
                yield Row(LIVE, 0, pos, _unpack(rec, t))
            except (IndexError, ValueError):
                found.append(blocks.finding("low", "records_damaged", f"record at {pos} not decoded"))
        pos += max(length, 4)
        pos = (pos + 3) & ~3
    if deleted:
        found.append(blocks.finding("medium", "deleted_blocks", f"{deleted} deleted blocks ({deleted_bytes} bytes); "
                                    "row starts are overwritten by the free-list link, see Hex"))


def _assemble(data: bytes, pos: int, kind: int) -> tuple[bytes | None, int]:
    """(record bytes or None for continuation blocks, length of this block)."""
    out, cur, seen, rec_len, first_len = bytearray(), pos, set(), None, 0
    while cur not in seen and 0 <= cur < len(data):
        seen.add(cur)
        k = data[cur]
        if k not in BLOCKS:
            return None, first_len or 4
        head, rl, dl, unused, nxt = BLOCKS[k]
        p = cur + 1
        if rl:
            rec_len, p = int.from_bytes(data[p:p + rl], "big"), p + rl
        size = (rec_len or 0) if not dl else int.from_bytes(data[p:p + dl], "big")
        p += dl
        if unused:
            p += 1
        link = int.from_bytes(data[p:p + 8], "big") if nxt else None
        start = cur + head
        out += data[start:start + size]
        if cur == pos:
            first_len = head + size + (data[cur + head - 1] if unused else 0)
            if k not in (1, 2, 3, 4, 5, 6, 13):
                return None, first_len
        if link is None or rec_len is None or len(out) >= rec_len:
            break
        cur = link
    return (bytes(out[:rec_len]) if rec_len is not None else None), first_len


def myisam_rows(src: Source, t: Table, found: list[dict[str, str]]) -> Iterator[Row]:
    buffer_layout(t)
    data = src.read(0, min(src.size, MAX_FILE))
    if src.size > MAX_FILE:
        found.append(blocks.finding("info", "file_limited", f"only the first {MAX_FILE >> 20} MiB read"))
    if t.pack_record:
        yield from _dynamic(data, t, found)
    elif t.reclength:
        yield from _static(data, t)
