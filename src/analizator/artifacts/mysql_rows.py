"""Bounded decoding of TABLE_MAP and v1/v2 row images in MySQL and MariaDB binlogs."""
import math
import struct
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from analizator.preview.innodb_types import decode
from analizator.preview.mysql_schema import FRAC, Column, decimal_size

OPS = {23: "INSERT", 24: "UPDATE", 25: "DELETE", 30: "INSERT", 31: "UPDATE", 32: "DELETE"}
INTS = {1: 1, 2: 2, 3: 4, 8: 8, 9: 3}
TEMPORAL = {17: ("timestamp", 4), 18: ("datetime", 5), 19: ("time", 3)}
META = {k: 1 for k in (4, 5, 17, 18, 19, 245, 249, 250, 251, 252, 255)}
META.update({k: 2 for k in (15, 16, 246, 247, 248, 253, 254)})


class Reader:
    def __init__(self, data: bytes):
        self.data, self.pos = data, 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise ValueError("short event body")
        self.pos += n
        return self.data[self.pos - n:self.pos]

    def uint(self, n: int) -> int:
        return int.from_bytes(self.take(n), "little")

    def length(self) -> int:
        first = self.uint(1)
        if first < 251:
            return first
        if first in (252, 253, 254):
            return self.uint({252: 2, 253: 3, 254: 8}[first])
        raise ValueError("invalid length prefix")

    def name(self) -> str:
        value = self.take(self.uint(1)).decode("utf-8", "replace")
        if self.uint(1):
            raise ValueError("unterminated name")
        return value


@dataclass
class TableMap:
    db: str
    name: str
    types: bytes
    meta: list[bytes]
    names: list[str]
    unsigned: set[int]


def table_map(r: Reader) -> TableMap:
    r.take(2)
    db, name, n = r.name(), r.name(), r.length()
    if not 1 <= n <= len(r.data) - r.pos:
        raise ValueError("invalid column count")
    types = r.take(n)
    meta = Reader(r.take(r.length()))
    fields = [meta.take(META.get(t, 0)) for t in types]
    if meta.pos != len(meta.data):
        raise ValueError("unsupported column metadata")
    r.take((n + 7) // 8)
    names = [f"@{i + 1}" for i in range(n)]
    unsigned: set[int] = set()
    while r.pos < len(r.data):
        tag = r.uint(1)
        value = Reader(r.take(r.length()))
        if tag == 4:
            labels = [value.take(value.length()).decode("utf-8", "replace") for _ in types]
            if len(set(labels)) == n and all(labels):
                names = labels
        elif tag == 1:  # Unlike row bitmaps, SIGNEDNESS uses MSB first, numeric columns only.
            numeric = [i for i, t in enumerate(types) if t in INTS or t in (4, 5, 246)]
            flags = value.take((len(numeric) + 7) // 8)
            unsigned = {i for j, i in enumerate(numeric) if flags[j // 8] & (128 >> (j % 8))}
    return TableMap(db, name, types, fields, names, unsigned)


def _value(r: Reader, t: int, m: bytes, unsigned: bool, preview: bool) -> Any:
    if t in INTS:
        return int.from_bytes(r.take(INTS[t]), "little", signed=not unsigned)
    if t in (4, 5):
        fmt = "<f" if t == 4 else "<d"
        number = struct.unpack(fmt, r.take(struct.calcsize(fmt)))[0]
        return number if math.isfinite(number) else str(number)
    if t == 246:
        prec, scale = m
        if not 0 <= scale <= prec <= 65 or not prec:
            raise ValueError("invalid decimal precision")
        return decode(Column("", "decimal", length=prec, scale=scale), r.take(decimal_size(prec, scale)))
    if t in TEMPORAL and m[0] <= 6:
        kind, width = TEMPORAL[t]
        return decode(Column("", kind, scale=m[0]), r.take(width + FRAC[m[0]]))
    if t == 7:
        return decode(Column("", "timestamp"), r.take(4)[::-1])
    if t in (10, 14):
        d = r.uint(3)
        return f"{d >> 9:04d}-{d >> 5 & 15:02d}-{d & 31:02d}"
    if t == 13:
        return decode(Column("", "year"), r.take(1))
    if t == 16:
        return int.from_bytes(r.take(m[1] + (m[0] + 7) // 8), "big")
    if t == 254 and m[0] in (247, 248):
        t = m[0]
    if t in (247, 248) and 1 <= m[1] <= 8:
        return r.uint(m[1])
    if t in (15, 253, 254):
        width = int.from_bytes(m, "little") if t != 254 else m[1] | (((m[0] & 48) ^ 48) << 4)
        raw = r.take(r.uint(1 if width < 256 else 2))
    elif t in (245, 249, 250, 251, 252, 255) and 1 <= m[0] <= 4:
        raw = r.take(r.uint(m[0]))
        if t == 245 and (not preview or len(raw) <= 4096):
            value = decode(Column("", "json"), raw)
            if isinstance(value, str):
                return value[:4096] if preview else value
    else:
        raise ValueError(f"unsupported column type {t}")
    payload = raw[:4096] if preview else raw
    try:
        text = payload.decode("utf-8")
    except UnicodeError:
        text = "0x" + payload.hex()
    return text if not preview or len(raw) <= 4096 else f"{text}… ({len(raw)} bytes)"


def _image(r: Reader, tab: TableMap, present: list[int], preview: bool) -> dict[str, Any]:
    nulls = r.uint((len(present) + 7) // 8)
    row: dict[str, Any] = {}
    remaining = 24000
    for bit, i in enumerate(present):
        v = None if nulls & (1 << bit) else _value(r, tab.types[i], tab.meta[i], i in tab.unsigned, preview)
        if preview:
            remaining -= len(tab.names[i]) + len(str(v)) + 8
            if remaining < 0:
                raise ValueError("row image exceeds display limit")
        row[tab.names[i]] = v
    return row


def changes(r: Reader, code: int, tab: TableMap, *, preview: bool = True) -> Iterator[dict[str, Any]]:
    r.take(2)
    if code >= 30:
        r.take(r.uint(2) - 2)
    n = r.length()
    if n != len(tab.types):
        raise ValueError("TABLE_MAP column count mismatch")

    def columns() -> list[int]:
        mask = r.uint((n + 7) // 8)
        return [i for i in range(n) if mask & (1 << i)]

    op = OPS[code]
    before = columns() if op != "INSERT" else []
    after = columns() if op != "DELETE" else []
    row = 0
    while r.pos < len(r.data):
        start = r.pos
        data: dict[str, Any] = {"database": tab.db, "table": tab.name, "row": row + 1}
        if op != "INSERT":
            data["before"] = _image(r, tab, before, preview)
        if op != "DELETE":
            data["after"] = _image(r, tab, after, preview)
        if r.pos == start:
            raise ValueError("empty row image")
        yield data
        row += 1
