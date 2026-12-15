# FILE: src/analizator/preview/innodb_mariadb.py
"""MariaDB instant ALTER TABLE (T-061a; MariaDB btr0cur.cc btr_cur_instant_init_low).

The clustered index root has page type 18 and PAGE_INSTANT = core field count << 3. The first
leaf record (MIN_REC flag) holds the defaults of added columns; when it is also delete-marked, a
BLOB after DB_ROLL_PTR maps the physical order of the non-key fields, including dropped columns
(their data stays in older rows and is shown as `dropped_N`).
"""
from analizator.preview.innodb_lob import read_extern
from analizator.preview.innodb_pages import (
    PAGE_HEADER,
    T_BLOB,
    T_INSTANT,
    InnoDBError,
    Leaf,
    Space,
    index_header,
    leaf_order,
    live_records,
    page_type,
    u16,
)
from analizator.preview.innodb_record import (
    DELETED,
    MIN_REC,
    Extern,
    Spec,
    compact_header,
    ext_ref,
    split_compact,
)
from analizator.preview.mysql_charsets import width
from analizator.preview.mysql_schema import Column, Table, big, fixed_size

DROPPED, NOT_NULL, IND = 1 << 15, 1 << 14, (1 << 10) - 1


def _root_core(space: Space, t: Table, leaves: list[Leaf]) -> int:
    for no in [3] + [lf.no for lf in leaves if lf.index_id == t.index_id]:
        try:
            p = space.page(no)
        except InnoDBError:
            continue
        if page_type(p) == T_INSTANT and index_header(p).index_id == t.index_id:
            return u16(p, PAGE_HEADER + 12) >> 3
    return 0


def _spec(c: Column) -> Spec:
    mn, mx = width(c.charset)
    return Spec(fixed_size(c, mn, mx, True), c.nullable and not c.system, big(c))


def _remap(t: Table, blob: bytes) -> None:
    lead = t.fields[:t.fields.index(next(i for i in t.fields if t.columns[i].name == "DB_ROLL_PTR")) + 1]
    if len(blob) < 4:
        raise InnoDBError("instant ALTER metadata BLOB too short")
    n = int.from_bytes(blob[:4], "big")
    if 4 + 2 * n > len(blob):
        raise InnoDBError("instant ALTER metadata BLOB truncated")
    user = [i for i, c in enumerate(t.columns) if not c.system]
    rest, dropped = [], 0
    for k in range(n):
        e = u16(blob, 4 + 2 * k)
        if e & DROPPED:
            dropped += 1
            ind = e & IND
            col = Column(f"dropped_{dropped}", "sysbytes" if ind > 1 else "dropped_var", not e & NOT_NULL,
                         length=ind - 1 if ind > 1 else (256 if ind else 255), version_dropped=1,
                         sql="dropped column (MariaDB instant DROP)")
            t.columns.append(col)
            rest.append(len(t.columns) - 1)
        elif (e & IND) < len(user):
            rest.append(user[e & IND])
        else:
            raise InnoDBError("instant ALTER metadata names an unknown column")
    t.fields = lead + rest


def _blob_ref(space: Space, t: Table, p: bytes, origin: int, n_lead: int) -> Extern:
    """The metadata BLOB reference sits right after DB_ROLL_PTR, with no length byte
    (rem0rec.cc: the field is always FIELD_REF_SIZE and off-page)."""
    lead = [_spec(t.columns[i]) for i in t.fields[:n_lead]]
    if any(not s.fixed for s in lead):
        raise InnoDBError("variable-length key with instant DROP/reorder not supported")
    start = origin + sum(s.fixed for s in lead)
    ref = ext_ref(p[start:start + 20])
    if ref.space != space.space_id or ref.offset != 38 or page_type(space.page(ref.page)) != T_BLOB:
        raise InnoDBError("instant ALTER metadata BLOB reference invalid")
    return ref


def apply(space: Space, t: Table, leaves: list[Leaf]) -> None:
    """Adjust `t` (from the .frm) to the instant ALTER state of its clustered index."""
    t.n_core = _root_core(space, t, leaves)
    if not t.n_core:
        return
    chain, _orphans = leaf_order([lf for lf in leaves if lf.index_id == t.index_id])
    if not chain:
        return
    p = space.page(chain[0])
    origin = next(live_records(p, index_header(p)), 0)
    h = compact_header(p, origin)
    if not origin or not h.info & MIN_REC:
        return
    n_lead = t.fields.index(next(i for i in t.fields if t.columns[i].name == "DB_ROLL_PTR")) + 1
    if h.info & DELETED:
        blob, _note = read_extern(space, _blob_ref(space, t, p, origin, n_lead), 1 << 16)
        _remap(t, blob)
    count = t.n_core + 1 + (h.n_add or 0)
    order = t.fields[:n_lead] + ([-1] if h.info & DELETED else []) + t.fields[n_lead:]
    specs = [Spec(20, False, False) if i < 0 else _spec(t.columns[i]) for i in order[:count]]
    pos = 0
    for i, v in zip(order[:count], split_compact(p, origin, specs, h), strict=True):
        if i < 0:
            continue  # the metadata BLOB itself
        if pos >= t.n_core and isinstance(v, bytes):
            t.columns[i].default = v
        pos += 1
    t.notes.append(f"MariaDB instant ALTER: {t.n_core} core fields")
