# FILE: src/analizator/preview/innodb_pages.py
"""InnoDB tablespace pages (T-061a): page size, FIL header, INDEX page header, record chains.

Pages are read on demand from the evidence; nothing is trusted: every offset is bounded by the
page, every chain by a visited set, so a hostile .ibd ends in InnoDBError or a skipped record.
"""
import struct
from collections import Counter, OrderedDict
from collections.abc import Iterator
from dataclasses import dataclass

from analizator.preview.plugin import Source

FIL_HEADER, FIL_TRAILER = 38, 8
PAGE_HEADER = FIL_HEADER  # INDEX page header follows the FIL header
T_INDEX, T_SDI, T_RTREE, T_INSTANT = 17855, 17853, 17854, 18
T_BLOB, T_SDI_BLOB, T_LOB_INDEX, T_LOB_DATA, T_LOB_FIRST = 10, 18, 22, 23, 24
T_ENCRYPTED = {15, 16, 17, 37401}  # MySQL encrypted / compressed+encrypted / RTREE enc.; MariaDB encrypted
T_COMPRESSED = {14, 34354}  # MySQL transparent page compression, MariaDB page_compressed
SIZES = (16384, 8192, 4096, 32768, 65536)
INF_COMPACT, SUP_COMPACT, INF_REDUNDANT, SUP_REDUNDANT = 99, 112, 101, 116
CACHE = 256
FIL_NULL = 0xFFFFFFFF


class InnoDBError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class IndexHeader:
    n_recs: int
    n_heap: int
    compact: bool
    free: int
    garbage: int
    level: int
    index_id: int
    max_trx_id: int


def u16(b: bytes, o: int) -> int:
    return int.from_bytes(b[o:o + 2], "big")


def u32(b: bytes, o: int) -> int:
    return int.from_bytes(b[o:o + 4], "big")


class Space:
    """One tablespace file (.ibd, ibdata1, mysql.ibd) with a small page cache."""

    def __init__(self, src: Source) -> None:
        self.src = src
        if src.size < 4 * 1024:
            raise InnoDBError("file too small for an InnoDB tablespace")
        head = src.read(0, FIL_HEADER + 32)
        self.space_id = u32(head, 34)
        self.flags = u32(head, FIL_HEADER + 16)
        self.page_size = self._detect()
        self.pages = src.size // self.page_size
        self._cache: OrderedDict[int, bytes] = OrderedDict()

    def _detect(self) -> int:
        for size in SIZES:
            if self.src.size < 2 * size:
                continue
            p = self.src.read(size, FIL_HEADER)
            if u32(p, 4) == 1 and u32(p, 34) == self.space_id:
                return size
        if self.src.size % 16384 == 0 and self.src.size // 16384 == 1:
            return 16384
        raise InnoDBError("page size not recognised (compressed ROW_FORMAT or not InnoDB)")

    def page(self, no: int) -> bytes:
        if not 0 <= no < self.pages:
            raise InnoDBError(f"page {no} outside the tablespace ({self.pages} pages)")
        hit = self._cache.get(no)
        if hit is not None:
            self._cache.move_to_end(no)
            return hit
        data = self.src.read(no * self.page_size, self.page_size)
        if len(data) != self.page_size:
            raise InnoDBError(f"page {no} truncated")
        self._cache[no] = data
        if len(self._cache) > CACHE:
            self._cache.popitem(last=False)
        return data


def page_type(p: bytes) -> int:
    return u16(p, 24)


def index_header(p: bytes) -> IndexHeader:
    h = PAGE_HEADER
    n_heap = u16(p, h + 4)
    return IndexHeader(n_recs=u16(p, h + 16), n_heap=n_heap & 0x7FFF, compact=bool(n_heap & 0x8000),
                       free=u16(p, h + 6), garbage=u16(p, h + 8), level=u16(p, h + 26),
                       index_id=int.from_bytes(p[h + 28:h + 36], "big"),
                       max_trx_id=int.from_bytes(p[h + 18:h + 26], "big"))


def next_rec(p: bytes, origin: int, compact: bool) -> int:
    if compact:
        rel = struct.unpack(">h", p[origin - 2:origin])[0]
        return (origin + rel) % len(p) if rel else 0
    return u16(p, origin - 2)


def info_bits(p: bytes, origin: int, compact: bool) -> int:
    return p[origin - (5 if compact else 6)] & 0xF0


def rec_status(p: bytes, origin: int, compact: bool) -> int:
    """0 ordinary, 1 node pointer, 2 infimum, 3 supremum (compact only; redundant: -1)."""
    return u16(p, origin - 4) & 7 if compact else -1


def _chain(p: bytes, start: int, compact: bool, stop: int, limit: int) -> Iterator[int]:
    lo, hi = PAGE_HEADER + 56, len(p) - FIL_TRAILER
    seen: set[int] = set()
    cur = start
    while cur and cur != stop and len(seen) < limit:
        if not lo <= cur < hi or cur in seen:
            return
        seen.add(cur)
        yield cur
        cur = next_rec(p, cur, compact)


def live_records(p: bytes, h: IndexHeader) -> Iterator[int]:
    """Origins of user records in key order (delete-marked ones included)."""
    inf, sup = (INF_COMPACT, SUP_COMPACT) if h.compact else (INF_REDUNDANT, SUP_REDUNDANT)
    first = next_rec(p, inf, h.compact)
    yield from _chain(p, first, h.compact, sup, h.n_heap + 2)


def free_records(p: bytes, h: IndexHeader) -> Iterator[int]:
    """Origins on the page garbage list (purged or deleted records, space not yet reused)."""
    yield from _chain(p, h.free, h.compact, -1, h.n_heap + 2)


@dataclass(frozen=True, slots=True)
class Leaf:
    no: int
    prev: int
    next: int
    index_id: int


def is_index(p: bytes) -> bool:
    """INDEX page, or MariaDB FIL_PAGE_TYPE_INSTANT root (type 18 is also a MySQL SDI BLOB page,
    whose first bytes are a part length and a page number: check the index page header)."""
    t = page_type(p)
    if t != T_INSTANT:
        return t == T_INDEX
    slots, top, heap = u16(p, PAGE_HEADER), u16(p, PAGE_HEADER + 2), u16(p, PAGE_HEADER + 4) & 0x7FFF
    return 2 <= slots < 8192 and SUP_COMPACT < top <= 65536 and heap >= 2


def scan_leaves(space: Space, limit: int | None = None) -> tuple[list[Leaf], Counter[int]]:
    """Leaf pages of every index (one short read per page), live or freed but not overwritten,
    and a tally of page types (encrypted / compressed pages are reported, not decoded)."""
    out: list[Leaf] = []
    kinds: Counter[int] = Counter()
    for no in range(space.pages if limit is None else min(space.pages, limit)):
        p = space.src.read(no * space.page_size, SUP_REDUNDANT + 8)
        if len(p) < SUP_REDUNDANT + 8:
            raise InnoDBError(f"short index header at page {no}")
        kinds[page_type(p)] += 1
        if is_index(p) and u32(p, 4) == no and u16(p, PAGE_HEADER + 26) == 0:
            out.append(Leaf(no, u32(p, 8), u32(p, 12), int.from_bytes(p[PAGE_HEADER + 28:PAGE_HEADER + 36], "big")))
    return out, kinds


def leaf_order(leaves: list[Leaf]) -> tuple[list[int], list[int]]:
    """(pages in key order along the longest prev/next chain, other leaves of the index = orphans)."""
    by_no = {lf.no: lf for lf in leaves}
    best: list[int] = []
    for start in (lf for lf in leaves if lf.prev == FIL_NULL):
        chain: list[int] = []
        seen: set[int] = set()
        cur: Leaf | None = start
        while cur is not None and cur.no not in seen:
            seen.add(cur.no)
            chain.append(cur.no)
            nxt = by_no.get(cur.next)
            cur = nxt if nxt is not None and nxt.prev == cur.no else None
        if len(chain) > len(best):
            best = chain
    chained = set(best)
    return best, [lf.no for lf in leaves if lf.no not in chained]
