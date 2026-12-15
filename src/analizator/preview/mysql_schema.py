# FILE: src/analizator/preview/mysql_schema.py
"""Table definitions of MySQL / MariaDB (T-061a), filled from SDI (MySQL 8) or a .frm file.

`fields` is the physical order of the clustered index record: key columns, then the system
columns DB_TRX_ID and DB_ROLL_PTR, then the remaining columns (DB_ROW_ID first without a key).
"""
from dataclasses import dataclass, field

SYSTEM = {"DB_ROW_ID": 6, "DB_TRX_ID": 6, "DB_ROLL_PTR": 7}
VARIABLE = frozenset({"varchar", "varbinary", "blob", "text", "json", "geometry", "vector"})
LOB = frozenset({"blob", "text", "json", "geometry"})
INT_SIZES = {"tinyint": 1, "smallint": 2, "mediumint": 3, "int": 4, "bigint": 8}
FRAC = (0, 1, 1, 2, 2, 3, 3)
DIG2BYTES = (0, 1, 1, 2, 2, 3, 3, 4, 4, 4)


@dataclass(slots=True)
class Column:
    name: str
    type: str  # canonical lower-case MySQL type name (int, varchar, datetime, enum, json, ...)
    nullable: bool = True
    unsigned: bool = False
    length: int = 0  # strings: max bytes; bit: bits; decimal: precision
    scale: int = 0  # decimal scale, fractional seconds of time types
    charset: str = "binary"
    elements: tuple[str, ...] = ()
    system: bool = False
    sql: str = ""  # column type as SQL text, for the schema view
    version_added: int = 0  # MySQL 8.0.29+ instant ADD/DROP COLUMN (row versions)
    version_dropped: int = 0
    physical_pos: int = -1
    rec_offset: int = -1  # .frm: offset in the server's row buffer (MyISAM row layout)
    default: bytes | None = None  # instantly added column: stored value for rows written before it


@dataclass(slots=True)
class Table:
    name: str
    columns: list[Column]
    fields: list[int]  # indexes into columns, physical order of the clustered index record
    engine: str = "InnoDB"
    row_format: str = ""
    index_id: int | None = None
    root: int | None = None
    source: str = ""
    instant: bool = False  # MySQL 8 INSTANT columns present (rows may carry fewer fields)
    n_core: int = 0  # MariaDB instant ALTER: fields of rows written before it (0 = not instant)
    reclength: int = 0  # .frm: row buffer length (MyISAM static rows)
    pack_record: bool = False  # .frm: HA_OPTION_PACK_RECORD (MyISAM dynamic rows)
    notes: list[str] = field(default_factory=list)

    def visible(self) -> list[int]:
        return [i for i, c in enumerate(self.columns) if not c.system]


def physical(columns: list[Column], key: list[int]) -> list[int]:
    """Clustered index field order for a key (column indexes); no key = DB_ROW_ID."""
    names = {c.name: i for i, c in enumerate(columns)}

    def ensure(name: str) -> int:
        if name not in names:
            columns.append(Column(name, "sysbytes", False, length=SYSTEM[name], system=True))
            names[name] = len(columns) - 1
        return names[name]

    lead = key or [ensure("DB_ROW_ID")]
    sysf = [ensure("DB_TRX_ID"), ensure("DB_ROLL_PTR")]
    rest = [i for i, c in enumerate(columns) if i not in lead and i not in sysf and not c.system]
    return lead + sysf + rest


def decimal_size(precision: int, scale: int) -> int:
    ints = precision - scale
    return (ints // 9) * 4 + DIG2BYTES[ints % 9] + (scale // 9) * 4 + DIG2BYTES[scale % 9]


def fixed_size(c: Column, mbmin: int, mbmax: int, compact: bool) -> int:
    """Bytes of a fixed-length field; 0 = variable (length in the record header)."""
    t = c.type
    if t in INT_SIZES:
        return INT_SIZES[t]
    simple = {"float": 4, "double": 8, "date": 3, "year": 1, "sysbytes": c.length, "datetime_old": 8,
              "time_old": 3, "timestamp_old": 4, "date_old": 4}
    if t in simple:
        return simple[t]
    frac = FRAC[min(max(c.scale, 0), 6)]
    temporal = {"time": 3, "datetime": 5, "timestamp": 4}
    if t in temporal:
        return temporal[t] + frac
    if t == "decimal":
        return decimal_size(c.length, c.scale)
    if t == "enum":
        return 1 if len(c.elements) < 256 else 2
    if t == "set":
        n = (len(c.elements) + 7) // 8
        return 8 if n > 4 else n
    if t == "bit":
        return (c.length + 7) // 8
    if t in ("char", "binary"):
        return c.length if (not compact or mbmin == mbmax) else 0
    return 0


def big(c: Column) -> bool:
    """Length may take two bytes in a COMPACT record header (DATA_BIG_COL)."""
    return c.type in LOB or c.length > 255


def sql_type(c: Column, mbmax: int) -> str:
    """Column type as SQL text (for .frm definitions, which store no type string)."""
    t = c.type.removesuffix("_old")
    if t in ("varchar", "char", "varbinary", "binary"):
        out = f"{t}({c.length // max(mbmax, 1)})"
    elif t == "decimal":
        out = f"decimal({c.length},{c.scale})"
    elif t in ("time", "datetime", "timestamp") and c.scale:
        out = f"{t}({c.scale})"
    elif t in ("enum", "set"):
        out = t + "(" + ",".join("'" + e.replace("'", "''") + "'" for e in c.elements) + ")"
    elif t == "bit":
        out = f"bit({c.length})"
    else:
        out = t
    if c.unsigned:
        out += " unsigned"
    if c.charset not in ("binary",) and t in ("varchar", "char", "text", "enum", "set"):
        out += f" CHARACTER SET {c.charset}"
    return out
