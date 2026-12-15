# FILE: src/analizator/preview/mysql_frm.py
"""Table definition from a .frm file (T-061a): MySQL <= 5.7 and MariaDB (layout as in dbsake /
MySQL table.cc open_binary_frm). Columns, primary key, engine, row format; nothing executed.
"""
from analizator.preview.innodb_pages import InnoDBError
from analizator.preview.mysql_charsets import charset, width
from analizator.preview.mysql_schema import Column, Table, physical, sql_type

MAGIC = b"\xfe\x01"
FORMINFO = 288
MAYBE_NULL, DECIMAL_FLAG, DEC_SHIFT, HA_NOSAME = 0x8000, 1, 8, 1
TYPES = {0: "decimal_old", 1: "tinyint", 2: "smallint", 3: "int", 4: "float", 5: "double", 6: "null",
         7: "timestamp_old", 8: "bigint", 9: "mediumint", 10: "date_old", 11: "time_old", 12: "datetime_old",
         13: "year", 14: "date", 15: "varchar", 16: "bit", 17: "timestamp", 18: "datetime", 19: "time",
         246: "decimal", 247: "enum", 248: "set", 249: "blob", 250: "blob", 251: "blob", 252: "blob",
         253: "varchar", 254: "char", 255: "geometry"}
NUMERIC = frozenset({"tinyint", "smallint", "mediumint", "int", "bigint", "float", "double", "decimal"})
ROW_FORMATS = {0: "DEFAULT", 1: "FIXED", 2: "DYNAMIC", 3: "COMPRESSED", 4: "REDUNDANT", 5: "COMPACT", 6: "PAGE"}
DB_TYPES = {12: "InnoDB", 9: "MyISAM", 42: "Aria", 6: "HEAP", 17: "MRG_MyISAM", 20: "CSV", 21: "ARCHIVE"}
MAX_TIME_WIDTH, MAX_DATETIME_WIDTH = 10, 19


def _u16(b: bytes, o: int) -> int:
    return int.from_bytes(b[o:o + 2], "little")


def _u32(b: bytes, o: int) -> int:
    return int.from_bytes(b[o:o + 4], "little")


def _names(blob: bytes) -> list[str]:
    return [n.decode("utf-8", "replace") for n in blob[1:-2].split(b"\xff")] if len(blob) > 2 else []


def _labels(blob: bytes) -> list[tuple[str, ...]]:
    groups = blob[:-1].split(b"\x00") if blob else []
    return [tuple(x.decode("utf-8", "replace") for x in g[1:-1].split(b"\xff")) for g in groups]


def _engine(b: bytes, extra: bytes) -> str:
    if len(extra) >= 2:
        n = _u16(extra, 0)
        pos = 2 + n
        if pos + 2 <= len(extra):
            m = _u16(extra, pos)
            name = extra[pos + 2:pos + 2 + m].decode("utf-8", "replace")
            if name:
                return name
    return DB_TYPES.get(b[3], f"legacy type {b[3]}")


def _column(name: str, m: bytes, labels: list[tuple[str, ...]]) -> Column:
    length, flags, ftype = _u16(m, 3), _u16(m, 8), m[13]
    t = TYPES.get(ftype, "unknown")
    cs = charset((m[11] << 8) | m[14]) if t != "geometry" else "binary"
    c = Column(name, t, nullable=bool(flags & MAYBE_NULL), length=length, charset=cs,
               rec_offset=int.from_bytes(m[5:8], "little") - 1)
    scale = (flags >> DEC_SHIFT) & 31
    if t in NUMERIC:
        c.unsigned = not flags & DECIMAL_FLAG
    if t == "decimal":
        c.scale = scale
        c.length = length - (1 if scale else 0) - (1 if length - (1 if scale else 0) else 0)
    elif t in ("time", "datetime", "timestamp"):
        c.scale = max(0, length - (MAX_TIME_WIDTH if t == "time" else MAX_DATETIME_WIDTH) - 1)
    elif t in ("enum", "set") and 0 < m[12] <= len(labels):
        c.elements = labels[m[12] - 1]
    if t == "blob" and cs != "binary":
        c.type = "text"
    elif t == "varchar" and cs == "binary":
        c.type = "varbinary"
    elif t == "char" and cs == "binary":
        c.type = "binary"
    c.sql = sql_type(c, width(cs)[1]) if t != "unknown" else f"type {ftype}"
    return c


def _primary(b: bytes, key_off: int, key_len: int, nullable: list[bool]) -> list[int]:
    ncols = len(nullable)
    k = b[key_off:key_off + key_len]
    if len(k) < 6 or k[0] == 0 or k[0] >= 128:
        return []
    keys, parts = k[0], k[1]
    extra_len = _u16(k, 4)
    names_at = 6 + keys * 8 + parts * 9
    names = [n.decode("utf-8", "replace") for n in k[names_at:names_at + extra_len].split(b"\x00")[0].split(b"\xff") if n]
    pos, primary, unique = 6, list[int](), list[int]()
    for kn in range(keys):
        flags, nparts = _u16(k, pos) ^ HA_NOSAME, k[pos + 4]
        pos += 8
        fields = [(_u16(k, pos + 9 * i) & 0x3FFF) - 1 for i in range(nparts)]
        pos += 9 * nparts
        if not all(0 <= f < ncols for f in fields):
            continue
        if kn < len(names) and names[kn] == "PRIMARY":
            primary = fields
        elif flags & HA_NOSAME and not unique and not any(nullable[f] for f in fields):
            unique = fields  # InnoDB clusters on the first UNIQUE NOT NULL key when there is no PRIMARY
    return primary or unique


def parse(b: bytes, name: str) -> Table:
    if len(b) < 64 or b[:2] != MAGIC:
        raise InnoDBError("not a binary .frm file")
    key_off, key_len = _u16(b, 6), _u16(b, 14)
    if key_len == 0xFFFF:
        key_len = _u32(b, 0x2F)
    rec_len = _u16(b, 16)
    extra = b[key_off + key_len + rec_len:key_off + key_len + rec_len + _u32(b, 0x37)]
    form = _u32(b, 64 + _u16(b, 4))
    if form + FORMINFO > len(b):
        raise InnoDBError(".frm form info outside the file")
    ncols, screens = _u16(b, form + 258), _u16(b, form + 260)
    names_len, labels_len = _u16(b, form + 268), _u16(b, form + 274)
    meta = form + FORMINFO + screens
    names_at = meta + 17 * ncols
    names = _names(b[names_at:names_at + names_len])
    labels = _labels(b[names_at + names_len:names_at + names_len + labels_len])
    if len(names) != ncols or names_at + names_len > len(b):
        raise InnoDBError(".frm column list damaged")
    cols = [_column(n, b[meta + 17 * i:meta + 17 * (i + 1)], labels) for i, n in enumerate(names)]
    key = _primary(b, key_off, key_len, [c.nullable for c in cols])
    tab = Table(name=name, columns=cols, fields=[], engine=_engine(b, extra),
                row_format=ROW_FORMATS.get(b[0x28], str(b[0x28])), source=".frm")
    tab.reclength, tab.pack_record = rec_len, bool(_u16(b, 0x1E) & 1)
    tab.fields = physical(tab.columns, key) if tab.engine.lower() == "innodb" else list(range(len(cols)))
    version = _u32(b, 0x33)
    tab.notes.append(f"created by server version {version // 10000}.{version // 100 % 100}.{version % 100}")
    return tab
