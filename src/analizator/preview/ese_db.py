# FILE: src/analizator/preview/ese_db.py
"""ESE catalog and table rows (T-051c): MSysObjects -> tables/columns/long-value trees -> rows."""
import struct
from collections.abc import Iterator, Mapping
from typing import Any

from analizator.preview.ese_pages import TAG_DEFUNCT, Entry, EseError, Pages
from analizator.preview.ese_record import (
    CATALOG_ROOT,
    MAX_VALUE,
    TAG_COMPRESSED,
    TAG_LONG_VALUE,
    TAG_MULTI,
    Column,
    Table,
    convert,
    decompress,
    fields,
    fixed_values,
)

CATALOG_COLUMNS = [Column(i, n, t, 0, 0) for i, n, t in (
    (1, "ObjidTable", 4), (2, "Type", 3), (3, "Id", 4), (4, "ColtypOrPgnoFDP", 4), (5, "SpaceUsage", 4),
    (6, "Flags", 4), (7, "PagesOrLocale", 4), (8, "RootFlag", 1), (9, "RecordOffset", 3), (10, "LCMapFlags", 4),
    (11, "KeyMost", 3), (12, "LVChunkMax", 4))]


def _int(raw: bytes | None, fmt: str) -> int:
    return struct.unpack(fmt, raw)[0] if raw is not None and len(raw) == struct.calcsize(fmt) else 0


def catalog(pages: Pages) -> list[Table]:
    tables: dict[int, Table] = {}
    for e in pages.leaf_entries(CATALOG_ROOT):
        fixed = fixed_values(e.data, CATALOG_COLUMNS)
        var = fields(e.data, pages.h.big)
        objid, kind = _int(fixed.get(1), "<I"), _int(fixed.get(2), "<H")
        name = var.get(128, (b"", 0))[0].decode("cp1252", errors="replace")
        if kind == 1:
            tables[objid] = Table(name, _int(fixed.get(4), "<I"))
        elif objid in tables and kind == 2:
            tables[objid].columns.append(Column(_int(fixed.get(3), "<I"), name, _int(fixed.get(4), "<I"),
                                                _int(fixed.get(5), "<I"), _int(fixed.get(7), "<I")))
        elif objid in tables and kind == 4:
            tables[objid].lv_fdp = _int(fixed.get(4), "<I")
    for t in tables.values():
        t.columns.sort(key=lambda c: c.id)
    return list(tables.values())


class _LongValues(Mapping[bytes, bytes]):
    """Index leaf numbers, not payloads. Only assemble the requested column."""

    def __init__(self, pages: Pages, root: int, warnings: set[str] | None) -> None:
        self.pages = pages
        self.warnings = warnings
        self.last_page: tuple[int, list[Entry]] | None = None
        self.locations: dict[bytes, list[int]] = {}
        if root:
            for pgno, entries in pages.leaf_pages(root):
                for key in {e.key[:4][::-1] for e in entries if len(e.key) == 8}:
                    self.locations.setdefault(key, []).append(pgno)

    def __iter__(self) -> Iterator[bytes]:
        return iter(self.locations)

    def __len__(self) -> int:
        return len(self.locations)

    def __getitem__(self, key: bytes) -> bytes:
        parts = []
        prefix = key[::-1]
        for pgno in self.locations[key]:
            if self.last_page is None or self.last_page[0] != pgno:
                self.last_page = pgno, self.pages.page_entries(pgno)[1]
            for e in self.last_page[1]:
                if len(e.key) == 8 and e.key[:4] == prefix and not e.flags & TAG_DEFUNCT:
                    parts.append((int.from_bytes(e.key[4:], "big"), e.data))
        parts.sort(key=lambda part: part[0])
        expected = 0
        for offset, chunk in parts:
            if offset != expected:
                if self.warnings is not None:
                    self.warnings.add(f"long value {key.hex()}: expected offset {expected}, found {offset}")
                raise KeyError(key)
            expected += len(chunk)
        return b"".join(chunk for _, chunk in parts)


def long_values(pages: Pages, t: Table, *, warnings: set[str] | None = None) -> Mapping[bytes, bytes]:
    return _LongValues(pages, t.lv_fdp, warnings)


def _multi(c: Column, raw: bytes) -> str:
    if len(raw) < 2:
        return ""
    first = struct.unpack_from("<H", raw, 0)[0] & 0x7FFF
    offs = [struct.unpack_from("<H", raw, 2 * i)[0] & 0x7FFF for i in range(min(first // 2, len(raw) // 2))]
    parts = [raw[a:b] for a, b in zip(offs, offs[1:] + [len(raw)], strict=False) if a <= b <= len(raw)]
    return "; ".join(str(convert(c, p)) for p in parts)


def _tagged_value(c: Column, raw: bytes, flags: int, lvs: Mapping[bytes, bytes] | None,
                  warnings: set[str] | None, *, preview: bool = False) -> Any:
    lead = None
    if flags & TAG_LONG_VALUE:
        value = lvs.get(raw) if lvs is not None else None
        if value is None:
            if warnings is not None:
                warnings.add(f"referenced long value {raw[:8].hex()} is unavailable")
            return f"<long value {raw[:8].hex()} not found>"
        if preview and warnings is not None and len(value) > MAX_VALUE:
            warnings.add(f"long value exceeds {MAX_VALUE} bytes")
        raw = value[:MAX_VALUE] if preview else value
    if flags & TAG_COMPRESSED and raw:
        lead = raw[0]
        try:
            raw = decompress(raw)
        except ValueError:
            if warnings is not None:
                warnings.add("compressed value could not be decoded")
            return raw
    if flags & TAG_MULTI:
        return _multi(c, raw)
    return convert(c, raw, lead)


def rows(pages: Pages, t: Table, limit: int | None, *, warnings: set[str] | None = None) -> Iterator[list[Any]]:
    if warnings is None:
        warnings = pages.warnings
    lvs: Mapping[bytes, bytes] | None = None
    for n, e in enumerate(pages.leaf_entries(t.fdp)):
        if limit is not None and n >= limit:
            return
        fixed, other = fixed_values(e.data, t.columns), fields(e.data, pages.h.big)
        row: list[Any] = []
        for c in t.columns:
            if c.id <= 127:
                row.append(convert(c, fixed[c.id]) if c.id in fixed else None)
            elif c.id <= 255:
                row.append(convert(c, other[c.id][0]) if c.id in other else None)
            elif c.id in other:
                raw, flags = other[c.id]
                if flags & TAG_LONG_VALUE and lvs is None:
                    lvs = long_values(pages, t, warnings=warnings)
                row.append(_tagged_value(c, raw, flags, lvs, warnings, preview=limit is not None))
            else:
                row.append(None)
        yield row


__all__ = ["EseError", "catalog", "rows", "long_values"]
