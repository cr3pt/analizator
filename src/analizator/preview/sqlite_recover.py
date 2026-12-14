# FILE: src/analizator/preview/sqlite_recover.py
"""Deleted SQLite records (T-051b): freeblocks, unallocated page space, freelist pages, and older
page versions (-wal frames, database pages that the -wal replaced).

Live table leaf pages are found by walking each table's b-tree from its root page; a record
found there belongs to that table. Records on freelist pages or older versions are matched to a
table by column count. Records still present with the same rowid and values are dropped.
"""
import re
import time
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from typing import Any

from analizator.preview import sqlite_records as R

MAX_RECORDS = 5000
MAX_SCAN = 8 << 20  # bytes of free space examined byte by byte (about 3 s per MiB of noise)
MAX_SECONDS = 15.0
NONZERO = re.compile(b"[^\x00]")


@dataclass(frozen=True, slots=True)
class TableInfo:
    name: str
    root: int
    columns: list[str]
    alias: int  # index of the INTEGER PRIMARY KEY column (stored as NULL), -1 if none


@dataclass(frozen=True, slots=True)
class Found:
    table: str
    source: str
    page: int
    record: R.Record


@dataclass
class Scan:
    page_size: int
    local_max: int
    tables: list[TableInfo]
    is_live: Callable[[str, int, list[Any]], bool]
    found: list[Found] = field(default_factory=list)
    seen: set[tuple[str, int | None, str]] = field(default_factory=set)
    budget: int = field(default_factory=lambda: MAX_SCAN)
    deadline: float = field(default_factory=lambda: time.monotonic() + MAX_SECONDS)

    @property
    def stopped(self) -> bool:
        return self.budget < 0 or len(self.found) >= MAX_RECORDS or time.monotonic() > self.deadline

    def match(self, owner: TableInfo | None, n: int) -> str | None:
        if owner is not None:
            return owner.name if 0 < n <= len(owner.columns) else None
        names = [t.name for t in self.tables if len(t.columns) == n]
        return names[0] if len(names) == 1 else (f"? ({n} columns)" if n > 0 else None)

    def add(self, table: str, source: str, page: int, rec: R.Record) -> None:
        if len(self.found) >= MAX_RECORDS or all(v is None for v in rec.values):
            return
        key = (table, rec.rowid, repr(rec.values))
        if key in self.seen or rec.rowid is not None and self.is_live(table, rec.rowid, rec.values):
            return
        self.seen.add(key)
        self.found.append(Found(table, source, page, rec))


def _cells(s: Scan, buf: bytes, a: int, b: int, owner: TableInfo | None, source: str, pgno: int) -> None:
    """Whole cells (payload length, rowid, record) anywhere in buf[a:b], byte by byte."""
    pos = a
    while pos < b and not s.stopped:
        if buf[pos] == 0:  # zeroed space: jump to the next non-zero byte
            m = NONZERO.search(buf, pos, b)
            pos = b if m is None else m.start()
            continue
        s.budget -= 1
        if s.budget & 0xFFF == 0 and time.monotonic() > s.deadline:
            break
        got = R.cell(buf, pos, b, s.local_max)
        table = None if got is None else s.match(owner, len(got[0].values))
        if got is None or table is None:
            pos += 1
            continue
        s.add(table, source, pgno, got[0])
        pos = got[1]


def _controls(values: list[Any]) -> int:
    return sum(1 for v in values if isinstance(v, str) for c in v if c < " " and c not in "\t\n\r")


def _fits(rec: R.Record, cell_size: int) -> bool:
    """The 4 overwritten bytes held payload length, rowid, header length and `lost` serial types
    (one byte each assumed): their sizes must be consistent with a cell ending where the record ends."""
    for plen_len in (1, 2):
        rowid_len = 3 - plen_len - rec.lost
        payload = cell_size - plen_len - rowid_len
        if rowid_len >= 1 and (payload < 128) == (plen_len == 1) and payload < 1 << 14:
            return True
    return False


def _freeblock(s: Scan, page: bytes, off: int, size: int, owner: TableInfo | None, pgno: int) -> None:
    """The first record lost its first 4 bytes (next pointer + size); the best of the possible
    alignments wins: no control characters in text, sizes consistent, ends on the block's end."""
    end = off + size
    best: tuple[tuple[int, int, int], TableInfo, R.Record, int] | None = None
    for t in [owner] if owner is not None else s.tables:
        for lost in range(min(3, len(t.columns))):
            got = R.headless(page, off + 4, end, len(t.columns), lost)
            if got is None:
                continue
            rec, stop = got
            score = (-_controls(rec.values), int(_fits(rec, stop - off)), int(stop == end))
            if best is None or score > best[0]:
                best = (score, t, rec, stop)
    if best is None:
        _cells(s, page, off + 4, end, owner, "freeblock", pgno)
        return
    s.add(best[1].name, "freeblock", pgno, best[2])
    _cells(s, page, best[3], end, owner, "freeblock", pgno)


def leaf(s: Scan, page: bytes, pgno: int, owner: TableInfo | None, source: str, live_cells: bool) -> None:
    """Free space of a table-leaf page; live_cells also takes its cells (older page versions)."""
    base = 100 if pgno == 1 else 0
    hdr = R.page_header(page, base)
    if hdr is None or hdr[0] != R.LEAF_TABLE:
        return
    _kind, first_free, count, start, size = hdr
    pointers = R.cell_pointers(page, base, count, size)
    if live_cells:
        for ptr in pointers:
            got = R.cell(page, ptr, len(page), s.local_max) if ptr < len(page) else None
            table = None if got is None else s.match(owner, len(got[0].values))
            if got is not None and table is not None:
                s.add(table, source, pgno, got[0])
    for off, fsize in R.freeblocks(page, first_free):
        _freeblock(s, page, off, fsize, owner, pgno)
    _cells(s, page, base + size + 2 * count, min(start, len(page)), owner, "unallocated", pgno)


def owners(data: bytes, page_size: int, tables: list[TableInfo]) -> dict[int, TableInfo]:
    npages = len(data) // page_size
    out: dict[int, TableInfo] = {}
    for t in tables:
        stack, seen = [t.root], set[int]()
        while stack and len(seen) < npages:
            pgno = stack.pop()
            if not 0 < pgno <= npages or pgno in seen:
                continue
            seen.add(pgno)
            page = data[(pgno - 1) * page_size:pgno * page_size]
            base = 100 if pgno == 1 else 0
            hdr = R.page_header(page, base)
            if hdr is None:
                continue
            if hdr[0] == R.LEAF_TABLE:
                out[pgno] = t
            elif hdr[0] == R.INTERIOR_TABLE:
                stack += [int.from_bytes(page[p:p + 4], "big") for p in R.cell_pointers(page, base, hdr[2], 12)]
                stack.append(int.from_bytes(page[base + 8:base + 12], "big"))
    return out


def freelist(data: bytes, page_size: int) -> Iterator[tuple[int, bool]]:
    """(page number, is trunk) of the freelist, from the database header."""
    npages = len(data) // page_size
    trunk, seen = int.from_bytes(data[32:36], "big"), set[int]()
    while 0 < trunk <= npages and trunk not in seen:
        seen.add(trunk)
        page = data[(trunk - 1) * page_size:trunk * page_size]
        yield trunk, True
        n = min(int.from_bytes(page[4:8], "big"), (page_size - 8) // 4)
        for i in range(n):
            leaf_no = int.from_bytes(page[8 + 4 * i:12 + 4 * i], "big")
            if 0 < leaf_no <= npages:
                yield leaf_no, False
        trunk = int.from_bytes(page[0:4], "big")


def recover(data: bytes, tables: list[TableInfo], is_live: Callable[[str, int, list[Any]], bool],
            older: Sequence[tuple[str, int, bytes]] = ()) -> tuple[list[Found], bool]:
    """older: (source label, page number, page bytes) of page versions no longer current.
    Returns (records, complete); complete is False when a size, record or time limit stopped the scan."""
    if len(data) < 100:
        return [], True
    ps = int.from_bytes(data[16:18], "big")
    ps = 65536 if ps == 1 else ps
    if ps < 512 or ps & (ps - 1):
        return [], True
    s = Scan(ps, ps - data[20] - 35, tables, is_live)
    own = owners(data, ps, tables)
    for pgno, t in sorted(own.items()):
        leaf(s, data[(pgno - 1) * ps:pgno * ps], pgno, t, "", False)
    for pgno, trunk in freelist(data, ps):
        page = data[(pgno - 1) * ps:pgno * ps]
        if trunk:
            _cells(s, page, 8 + 4 * min(int.from_bytes(page[4:8], "big"), (ps - 8) // 4), ps, None, "freelist", pgno)
        elif (R.page_header(page, 0) or (0,))[0] == R.LEAF_TABLE:
            leaf(s, page, pgno, None, "freelist page", True)
        else:
            _cells(s, page, 0, ps, None, "freelist", pgno)
    for label, pgno, page in older:
        leaf(s, page, pgno, own.get(pgno), label, True)
    return s.found, not s.stopped
