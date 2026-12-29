# FILE: src/analizator/preview/ese_db.py
"""ESE catalog and table rows (T-051c): MSysObjects -> tables/columns/long-value trees -> rows."""
import struct
from collections.abc import Iterator
from typing import Any

from analizator.preview.ese_pages import EseError, Pages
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
MAX_LV_BYTES = 64 << 20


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


def long_values(pages: Pages, t: Table, *, warnings: set[str] | None = None) -> dict[bytes, bytes]:
    """Long value id (as stored in records, 4 bytes LE) -> assembled data."""
    segs: dict[bytes, list[tuple[int, bytes]]] = {}
    total = 0
    if not t.lv_fdp:
        return {}
    for e in pages.leaf_entries(t.lv_fdp):
        if len(e.key) == 8:
            segs.setdefault(e.key[:4][::-1], []).append((int.from_bytes(e.key[4:], "big"), e.data))
            total += len(e.data)
            if total > MAX_LV_BYTES:
                if warnings is not None:
                    warnings.add(f"long-value tree exceeds {MAX_LV_BYTES} bytes")
                break
    return {k: b"".join(d for _o, d in sorted(v)) for k, v in segs.items()}


def _multi(c: Column, raw: bytes) -> str:
    if len(raw) < 2:
        return ""
    first = struct.unpack_from("<H", raw, 0)[0] & 0x7FFF
    offs = [struct.unpack_from("<H", raw, 2 * i)[0] & 0x7FFF for i in range(min(first // 2, len(raw) // 2))]
    parts = [raw[a:b] for a, b in zip(offs, offs[1:] + [len(raw)], strict=False) if a <= b <= len(raw)]
    return "; ".join(str(convert(c, p)) for p in parts)


def _tagged_value(c: Column, raw: bytes, flags: int, lvs: dict[bytes, bytes] | None,
                  warnings: set[str] | None) -> Any:
    lead = None
    if flags & TAG_LONG_VALUE:
        if lvs is None or raw[:4] not in lvs:
            if warnings is not None:
                warnings.add("referenced long value is unavailable")
            return f"<long value {raw[:8].hex()} not found>"
        if warnings is not None and len(lvs[raw[:4]]) > MAX_VALUE:
            warnings.add(f"long value exceeds {MAX_VALUE} bytes")
        raw = lvs[raw[:4]][:MAX_VALUE]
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
    lvs: dict[bytes, bytes] | None = None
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
                row.append(_tagged_value(c, raw, flags, lvs, warnings))
            else:
                row.append(None)
        yield row


__all__ = ["EseError", "catalog", "rows", "long_values"]
