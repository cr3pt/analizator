# FILE: src/analizator/preview/innodb_lob.py
"""Off-page column values (T-061a): old BLOB page chains (MySQL 5.x, MariaDB, SDI) and the
MySQL 8 LOB format (first page with an index list of entries -> data pages).

Reads stop at the reference length, at `limit` bytes and at loops; a page of the wrong type
ends the value with what was read so far and a note.
"""
from analizator.preview.innodb_pages import (
    FIL_NULL,
    T_BLOB,
    T_LOB_DATA,
    T_LOB_FIRST,
    T_LOB_INDEX,
    T_SDI_BLOB,
    InnoDBError,
    Space,
    page_type,
    u16,
    u32,
)
from analizator.preview.innodb_record import Extern

ENTRY = 60
FIRST_DATA = 96 + 10 * ENTRY  # first LOB page: header, 10 index entries, then data
DATA_PAGE = 49  # LOB data page: FIL header + version(1) + data_len(4) + trx_id(6)
MAX_PAGES = 1 << 16


def _old_chain(space: Space, ext: Extern, want: int) -> bytes:
    out, page, offset, seen = bytearray(), ext.page, ext.offset, set[int]()
    while page != FIL_NULL and len(out) < want and page not in seen and len(seen) < MAX_PAGES:
        seen.add(page)
        p = space.page(page)
        if page_type(p) not in (T_BLOB, T_SDI_BLOB):
            raise InnoDBError(f"BLOB page {page} has type {page_type(p)}")
        part, nxt = u32(p, offset), u32(p, offset + 4)
        start = offset + 8
        out += p[start:start + min(part, len(p) - 8 - start)]
        page, offset = nxt, 38
    return bytes(out[:want])


def _new_lob(space: Space, ext: Extern, want: int) -> bytes:
    first = space.page(ext.page)
    out, seen = bytearray(), set[tuple[int, int]]()
    page, off = u32(first, 64 + 4), u16(first, 64 + 8)  # index list: length(4), first entry address
    while page != FIL_NULL and len(out) < want and (page, off) not in seen and len(seen) < MAX_PAGES:
        seen.add((page, off))
        p = space.page(page)
        if page_type(p) not in (T_LOB_FIRST, T_LOB_INDEX) or off + ENTRY > len(p):
            raise InnoDBError(f"LOB index entry at page {page} offset {off} unreadable")
        e = p[off:off + ENTRY]
        data_page, data_len = u32(e, 48), u16(e, 52)  # lob0index.h: page_no (4), data_len (2)
        if data_page == ext.page:
            out += first[FIRST_DATA:FIRST_DATA + data_len]
        else:
            d = space.page(data_page)
            if page_type(d) != T_LOB_DATA:
                raise InnoDBError(f"LOB data page {data_page} has type {page_type(d)}")
            out += d[DATA_PAGE:DATA_PAGE + data_len]
        page, off = u32(e, 6), u16(e, 10)
    return bytes(out[:want])


def read_extern(space: Space, ext: Extern, limit: int) -> tuple[bytes, str]:
    """(prefix + external part, note); note is empty when the whole value was read."""
    want = min(ext.length, max(0, limit - len(ext.prefix)))
    try:
        kind = page_type(space.page(ext.page))
        if kind == T_LOB_FIRST:
            rest = _new_lob(space, ext, want)
        elif kind in (T_BLOB, T_SDI_BLOB):
            rest = _old_chain(space, ext, want)
        else:
            return ext.prefix, f"off-page value at page {ext.page}: page type {kind} not supported"
    except InnoDBError as exc:
        return ext.prefix, f"off-page value at page {ext.page}: {exc}"
    note = "" if len(rest) == ext.length else f"off-page value: {len(rest)} of {ext.length} bytes read"
    return ext.prefix + rest, note
