# FILE: src/analizator/preview/innodb_record.py
"""InnoDB clustered index records (T-061a): COMPACT/DYNAMIC and REDUNDANT field splitting.

A field comes back as bytes, None (SQL NULL) or Extern (value stored off-page: local prefix +
20-byte reference). MySQL 8 INSTANT rows carry their own field count or row version.
"""
from dataclasses import dataclass

from analizator.preview.innodb_pages import InnoDBError, u16

INSTANT, VERSION, DELETED, MIN_REC = 0x80, 0x40, 0x20, 0x10
EXTERN_REF = 20


@dataclass(frozen=True, slots=True)
class Spec:
    fixed: int  # bytes; 0 = variable length
    nullable: bool
    big: bool  # a 2-byte length is possible (COMPACT)


@dataclass(frozen=True, slots=True)
class Extern:
    prefix: bytes
    space: int
    page: int
    offset: int
    length: int


Value = bytes | None | Extern


@dataclass(frozen=True, slots=True)
class Header:
    info: int
    n_fields: int | None  # INSTANT rows (MySQL 8.0.12-8.0.28): fields in the record
    version: int | None  # row version (MySQL 8.0.29+)
    n_add: int | None  # MariaDB REC_STATUS_INSTANT: fields beyond the core ones, minus one
    nulls_at: int  # first byte (reading backwards) of the null bitmap


def compact_header(p: bytes, origin: int) -> Header:
    if not 5 <= origin < len(p):
        raise InnoDBError("record outside the page")
    info = p[origin - 5] & 0xF0
    status = u16(p, origin - 4) & 7
    pos = origin - 6
    n_fields = version = n_add = None
    b = p[pos]
    if status == 4:  # MariaDB: low 7 bits first
        n_add, pos = ((b & 0x7F) | (p[pos - 1] << 7), pos - 2) if b & 0x80 else (b, pos - 1)
    elif info & INSTANT:  # MySQL: high bits first
        n_fields, pos = (((b & 0x7F) << 8) | p[pos - 1], pos - 2) if b & 0x80 else (b, pos - 1)
    elif info & VERSION:
        version, pos = b, pos - 1
    return Header(info, n_fields, version, n_add, pos)


def ext_ref(data: bytes) -> Extern:
    if len(data) < EXTERN_REF:
        raise InnoDBError("external field reference too short")
    ref = data[-EXTERN_REF:]
    return Extern(data[:-EXTERN_REF], int.from_bytes(ref[0:4], "big"), int.from_bytes(ref[4:8], "big"),
                  int.from_bytes(ref[8:12], "big"), int.from_bytes(ref[16:20], "big"))


def split_compact(p: bytes, origin: int, specs: list[Spec], h: Header) -> list[Value]:
    """Fields of a COMPACT/DYNAMIC record laid out as `specs` (already cut to the row's fields)."""
    n_null = sum(1 for s in specs if s.nullable)
    nulls, lens = h.nulls_at, h.nulls_at - (n_null + 7) // 8
    if lens < 0:
        raise InnoDBError("record header outside the page")
    bit, pos = 0, origin
    out: list[Value] = []
    for s in specs:
        if s.nullable:
            is_null = p[nulls - bit // 8] & (1 << (bit % 8))
            bit += 1
            if is_null:
                out.append(None)
                continue
        ext = False
        if s.fixed:
            size = s.fixed
        else:
            if lens < 0:
                raise InnoDBError("length bytes outside the page")
            first = size = p[lens]
            lens -= 1
            if s.big and first & 0x80:
                size, ext = ((first & 0x3F) << 8) | p[lens], bool(first & 0x40)
                lens -= 1
        if pos + size > len(p):
            raise InnoDBError("field outside the page")
        data = p[pos:pos + size]
        pos += size
        out.append(ext_ref(data) if ext else data)
    return out


def split_redundant(p: bytes, origin: int, count: int) -> list[Value]:
    """Fields of a REDUNDANT record (end offsets array, NULL and extern flags per field)."""
    if not 6 <= origin < len(p):
        raise InnoDBError("record outside the page")
    n = (u16(p, origin - 5) >> 1) & 0x3FF
    short = p[origin - 3] & 1
    size = 1 if short else 2
    if n < count or origin - 6 - n * size < 0:
        raise InnoDBError(f"record has {n} fields, {count} expected")
    out: list[Value] = []
    start = 0
    for i in range(count):
        at = origin - 6 - (i + 1) * size
        raw = p[at] if short else u16(p, at)
        null = bool(raw & (0x80 if short else 0x8000))
        ext = not short and bool(raw & 0x4000)
        end = raw & (0x7F if short else 0x3FFF)
        if null:
            out.append(None)  # a NULL fixed field still takes its bytes: end covers them
            start = end
            continue
        if end < start or origin + end > len(p):
            raise InnoDBError("field offsets out of order")
        data = p[origin + start:origin + end]
        out.append(ext_ref(data) if ext else data)
        start = end
    return out


def redundant_info(p: bytes, origin: int) -> int:
    return p[origin - 6] & 0xF0
