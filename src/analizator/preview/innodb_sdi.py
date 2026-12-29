# FILE: src/analizator/preview/innodb_sdi.py
"""MySQL 8 Serialized Dictionary Information (T-061a): table definitions stored in the .ibd itself
(SDI B-tree pages: zlib-compressed JSON, ibd2sdi format) and in MyISAM .sdi files (plain JSON).
"""
import base64
import json
import re
import zlib
from typing import Any

from analizator.preview.innodb_lob import read_extern
from analizator.preview.innodb_pages import T_SDI, InnoDBError, Space, index_header, live_records
from analizator.preview.innodb_record import DELETED, Extern, Spec, compact_header, split_compact
from analizator.preview.mysql_charsets import charset
from analizator.preview.mysql_schema import Column, Table, physical

MAX_SDI = 32 << 20
SDI_SPECS = [Spec(4, False, False), Spec(8, False, False), Spec(6, False, False), Spec(7, False, False),
             Spec(4, False, False), Spec(4, False, False), Spec(0, False, True)]
TYPES = {1: "decimal_old", 2: "tinyint", 3: "smallint", 4: "int", 5: "float", 6: "double", 7: "null",
         8: "timestamp_old", 9: "bigint", 10: "mediumint", 11: "date_old", 12: "time_old",
         13: "datetime_old", 14: "year", 15: "date", 16: "varchar", 17: "bit", 18: "timestamp",
         19: "datetime", 20: "time", 21: "decimal", 22: "enum", 23: "set", 24: "blob", 25: "blob",
         26: "blob", 27: "blob", 28: "varchar", 29: "char", 30: "geometry", 31: "json", 33: "vector"}
DROPPED = re.compile(r"!hidden!_dropped_v(\d+)_p(\d+)_(.*)", re.S)
ROW_FORMATS = {1: "FIXED", 2: "DYNAMIC", 3: "COMPRESSED", 4: "REDUNDANT", 5: "COMPACT", 6: "PAGED"}


def kv(text: str) -> dict[str, str]:
    return dict(p.split("=", 1) for p in (text or "").split(";") if "=" in p)


def sdi_objects(space: Space) -> list[dict[str, Any]]:
    """Every live SDI record of the tablespace as parsed JSON (ibd2sdi objects)."""
    out = []
    for no in range(space.pages):
        head = space.src.read(no * space.page_size + 24, 2)
        if len(head) != 2:
            raise InnoDBError(f"short SDI page header at page {no}")
        if int.from_bytes(head, "big") != T_SDI:
            continue
        p = space.page(no)
        h = index_header(p)
        if h.level or not h.compact:
            continue
        for origin in live_records(p, h):
            try:
                hd = compact_header(p, origin)
                if hd.info & DELETED:
                    continue
                obj = _decode(space, split_compact(p, origin, SDI_SPECS, hd))
            except InnoDBError:
                continue
            if obj is not None:
                out.append(obj)
    return out


def _decode(space: Space, f: list[Any]) -> dict[str, Any] | None:
    data = f[6]
    if isinstance(data, Extern):
        data, _note = read_extern(space, data, MAX_SDI)
    if not isinstance(data, bytes):
        return None
    try:
        raw = zlib.decompressobj().decompress(data, MAX_SDI)
        obj = json.loads(raw)
    except (zlib.error, ValueError):
        return None
    return obj if isinstance(obj, dict) else None


def column(c: dict[str, Any]) -> Column:
    t = TYPES.get(int(c.get("type", 0)), "unknown")
    cs = charset(int(c.get("collation_id", 63)))
    if t == "blob" and cs != "binary":
        t = "text"
    elif t == "varchar" and cs == "binary":
        t = "varbinary"
    elif t == "char" and cs == "binary":
        t = "binary"
    priv = kv(c.get("se_private_data", ""))
    length = int(c.get("char_length", 0))
    if t == "decimal":
        length = int(c.get("numeric_precision", 0))
    elif t == "bit":
        length = int(c.get("numeric_precision", 0)) or length
    elems = tuple(base64.b64decode(e.get("name", "")).decode("utf-8", "replace") for e in c.get("elements") or ())
    name = str(c.get("name", ""))
    m = DROPPED.fullmatch(name)
    if m:
        name = f"{m.group(3)} (dropped v{m.group(1)})"
    dflt = bytes.fromhex(priv["default"]) if re.fullmatch(r"(?:[0-9a-fA-F]{2})*", priv.get("default", "-")) else None
    return Column(name=name, type=t, default=dflt, nullable=bool(c.get("is_nullable")),
                  unsigned=bool(c.get("is_unsigned")), length=length,
                  scale=int(c.get("numeric_scale") or 0) if t == "decimal" else int(c.get("datetime_precision") or 0),
                  charset=cs, elements=elems, sql=str(c.get("column_type_utf8", "")),
                  version_added=int(priv.get("version_added", 0)), version_dropped=int(priv.get("version_dropped", 0)),
                  physical_pos=int(priv.get("physical_pos", -1)))


def table(obj: dict[str, Any], space_id: int | None = None) -> Table | None:
    if obj.get("dd_object_type") != "Table":
        return None
    t = obj.get("dd_object") or {}
    cols = [column(c) for c in t.get("columns") or ()]
    for c in cols:
        if c.name in ("DB_ROW_ID", "DB_TRX_ID", "DB_ROLL_PTR"):
            c.type, c.system, c.length = "sysbytes", True, {"DB_ROLL_PTR": 7}.get(c.name, 6)
    indexes = t.get("indexes") or []
    tab = Table(name=str(t.get("name", "")), columns=cols, fields=[], engine=str(t.get("engine", "")),
                row_format=ROW_FORMATS.get(int(t.get("row_format") or 0), ""), source="SDI")
    if indexes:
        ix = indexes[0]
        tab.fields = [int(e["column_opx"]) for e in ix.get("elements") or () if 0 <= int(e["column_opx"]) < len(cols)]
        priv = kv(ix.get("se_private_data", ""))
        for part in t.get("partitions") or ():
            pix = (part.get("indexes") or [{}])[0]
            pp = kv(pix.get("se_private_data", ""))
            if space_id is not None and pp.get("space_id") == str(space_id):
                priv = pp
        if "id" in priv:
            tab.index_id, tab.root = int(priv["id"]), int(priv.get("root", 0)) or None
    if not tab.fields:
        tab.fields = physical(cols, [])
    tab.pack_record = "pack_record=1" in str(t.get("options", ""))
    tab.instant = any(c.version_added or c.version_dropped for c in cols) or "instant_col" in str(t.get("se_private_data"))
    return tab


def tables(space: Space) -> list[Table]:
    out = []
    for obj in sdi_objects(space):
        tab = table(obj, space.space_id)
        if tab is not None:
            out.append(tab)
    return out
