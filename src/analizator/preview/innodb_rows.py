# FILE: src/analizator/preview/innodb_rows.py
"""Rows of one InnoDB table (T-061a/b): live records along the clustered index leaf chain, and
deleted ones: delete-marked (not purged yet), page garbage lists (purged, space not reused) and
leaf pages of the index outside the chain (freed pages not yet overwritten).
"""
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from analizator.preview.innodb_lob import read_extern
from analizator.preview.innodb_pages import (
    InnoDBError,
    Leaf,
    Space,
    free_records,
    index_header,
    leaf_order,
    live_records,
    rec_status,
)
from analizator.preview.innodb_record import (
    DELETED,
    MIN_REC,
    Extern,
    Header,
    Spec,
    Value,
    compact_header,
    redundant_info,
    split_compact,
    split_redundant,
)
from analizator.preview.innodb_types import decode
from analizator.preview.mysql_charsets import width
from analizator.preview.mysql_schema import Column, Table, big, fixed_size

LIVE, MARKED, PURGED, FREED = "live", "delete-marked", "page free list", "freed page"


@dataclass(slots=True)
class Row:
    source: str
    page: int
    offset: int
    values: list[Any]  # one per Table.columns entry (None when the row version lacks it)


@dataclass(slots=True)
class Stats:
    damaged: int = 0
    scrubbed: int = 0
    notes: list[str] | None = None
    live: bool = True  # notes about incomplete values only for live rows (deleted ones are expected)

    def note(self, text: str) -> None:
        if not self.live:
            return
        self.notes = (self.notes or [])
        if len(self.notes) < 20 and text not in self.notes:
            self.notes.append(text)


def _spec(c: Column, compact: bool) -> Spec:
    mn, mx = width(c.charset)
    return Spec(fixed_size(c, mn, mx, compact), c.nullable and not c.system, big(c))


def _layout(t: Table, h: Header | None) -> list[int]:
    """Column indexes of the fields this record holds, in physical order."""
    if t.n_core:  # MariaDB instant ALTER: core fields, or core + 1 + n_add for REC_STATUS_INSTANT rows
        n = t.n_core if h is None or h.n_add is None else t.n_core + 1 + h.n_add
        return t.fields[:n]
    if any(c.physical_pos >= 0 for c in t.columns):  # MySQL 8.0.29+: row versions
        v = h.version if h is not None and h.version is not None else 0
        have = [i for i, c in enumerate(t.columns) if c.physical_pos >= 0 and c.version_added <= v
                and not (c.version_dropped and c.version_dropped <= v)]
        return sorted(have, key=lambda i: t.columns[i].physical_pos)
    if t.instant:  # MySQL 8.0.12-8.0.28: rows carry their field count, older rows the original ones
        base = [i for i in t.fields if not t.columns[i].version_added]
        n = h.n_fields if h is not None and h.n_fields is not None else len(base)
        return t.fields[:n]
    return t.fields


def record(space: Space, t: Table, p: bytes, origin: int, compact: bool, limit: int,
           stats: Stats) -> tuple[int, list[Any]]:
    """(info bits, values per table column) of one clustered index record."""
    if compact:
        h = compact_header(p, origin)
        cols = _layout(t, h)
        raw = split_compact(p, origin, [_spec(t.columns[i], True) for i in cols], h)
        info = h.info
    else:
        cols = t.fields
        raw = split_redundant(p, origin, len(cols))
        info = redundant_info(p, origin)
    values: list[Any] = [None] * len(t.columns)
    for i, v in zip(cols, raw, strict=True):
        values[i] = _value(space, t.columns[i], v, limit, stats)
    have = set(cols)
    for i in t.fields:  # columns added later: rows written before hold the stored default
        c = t.columns[i]
        if i not in have and c.default is not None:
            values[i] = decode(c, c.default)
    return info, values


def _value(space: Space, c: Column, v: Value, limit: int, stats: Stats) -> Any:
    if v is None:
        return None
    if isinstance(v, Extern):
        data, note = read_extern(space, v, limit)
        if note:
            stats.note(f"{c.name}: {note}")
        v = data
    if c.system:
        return v.hex()
    return decode(c, v)


def _page_rows(space: Space, t: Table, no: int, freed: bool, limit: int, stats: Stats) -> Iterator[Row]:
    p = space.page(no)
    h = index_header(p)
    if h.index_id != t.index_id or h.level:
        return
    for origin in live_records(p, h):
        stats.live = not freed
        if h.compact and rec_status(p, origin, True) in (1, 2, 3):  # node pointer, infimum, supremum
            continue
        try:
            info, vals = record(space, t, p, origin, h.compact, limit, stats)
        except (InnoDBError, IndexError, ValueError):
            stats.damaged += 1
            continue
        if info & MIN_REC:
            continue  # MariaDB instant ALTER metadata record
        yield Row(FREED if freed else MARKED if info & DELETED else LIVE, no, origin, vals)
    stats.live = False
    for origin in free_records(p, h):
        if not any(p[origin:origin + 8]):
            stats.scrubbed += 1  # MariaDB zero-fills purged records
            continue
        try:
            _info, vals = record(space, t, p, origin, h.compact, limit, stats)
        except (InnoDBError, IndexError, ValueError):
            stats.damaged += 1  # garbage record partly overwritten by a newer one
            continue
        yield Row(PURGED, no, origin, vals)


def rows(space: Space, t: Table, leaves: list[Leaf], limit: int, stats: Stats) -> Iterator[Row]:
    mine = [lf for lf in leaves if lf.index_id == t.index_id]
    chain, orphans = leaf_order(mine)
    for no in chain:
        yield from _page_rows(space, t, no, False, limit, stats)
    for no in orphans:
        yield from _page_rows(space, t, no, True, limit, stats)
