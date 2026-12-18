# FILE: src/analizator/preview/mysql.py
"""MySQL / MariaDB data files (T-061): InnoDB tablespaces (.ibd, ibdata1, mysql.ibd), MyISAM
(.MYD), binary logs, table definitions (.frm, .sdi). Own parsers, no server is started and nothing from the
evidence is executed. Rows are copied into a private in-memory SQLite database and shown with
the same browser as SQLite (row pages, read-only SELECT); deleted rows in `<table> [deleted]`.
"""
import json
import re
import sqlite3
from collections.abc import Iterator
from typing import Any

from analizator.artifacts.mysql_binlog import MAGIC, events
from analizator.preview import blocks
from analizator.preview.blocks import Block
from analizator.preview.innodb_mariadb import apply as mariadb_instant
from analizator.preview.innodb_pages import (
    T_COMPRESSED,
    T_ENCRYPTED,
    InnoDBError,
    Space,
    scan_leaves,
)
from analizator.preview.innodb_rows import LIVE, Stats, rows
from analizator.preview.innodb_sdi import table as sdi_table
from analizator.preview.innodb_sdi import tables as sdi_tables
from analizator.preview.myisam import myisam_rows
from analizator.preview.mysql_frm import parse as parse_frm
from analizator.preview.mysql_load import columns, create, ddl, insert
from analizator.preview.mysql_schema import Table
from analizator.preview.plugin import Options, PreviewError, Source
from analizator.preview.sqldump import new_db
from analizator.preview.sqlite_browse import Guard, browse
from analizator.timeutil import to_iso

NAME = "mysql"
MAX_TABLE_ROWS = 200_000
MAX_VALUE = 1 << 20  # bytes of one off-page value copied into the browser
MAX_DEF = 4 << 20  # .frm / .sdi files read whole


def _stem(name: str) -> str:
    base = name.rsplit(".", 1)[0]
    return re.split(r"#[pP]#", base, maxsplit=1)[0]  # partition files: t#p#p0.ibd -> t.frm


def probe(head: bytes, name: str) -> int:
    if head.startswith(MAGIC):
        return 100
    low = name.lower()
    if len(head) >= 64 and head[24:26] == b"\x00\x08" and head[4:8] == b"\x00" * 4 and head[34:38] == head[38:42]:
        return 95 if low.endswith(".ibd") or re.fullmatch(r"ibdata\d+|undo_?\d+", low) else 60
    if head[:2] == b"\xfe\x01" and low.endswith(".frm"):
        return 95
    if low.endswith(".sdi") and head.lstrip()[:1] == b"{" and b"dd_object_type" in head:
        return 95
    if low.endswith(".myd"):
        return 80
    return 0


def _definition(src: Source, ext: str) -> Table | None:
    near = getattr(src, "neighbor", None)
    if near is None:
        return None
    other = near(_stem(src.name) + ext)
    many = getattr(src, "neighbors", None)
    if ext == ".sdi" and many is not None:  # MySQL 8 MyISAM: <table>_<id>.sdi
        found = [s for s in many(_stem(src.name) + "_", ".sdi") if s.name[len(_stem(src.name)) + 1:-4].isdigit()]
        other = found[0] if len(found) == 1 else None
    if other is None or other.size > MAX_DEF:
        return None
    data = other.read(0, other.size)
    try:
        return parse_frm(data, _stem(src.name)) if ext == ".frm" else _sdi_file(data)
    except (InnoDBError, ValueError, IndexError):
        return None


def _sdi_file(data: bytes) -> Table | None:
    obj = json.loads(data)
    return sdi_table(obj if isinstance(obj, dict) else {})


def _cell(v: Any) -> Any:
    return str(v) if type(v) is int and not -(1 << 63) <= v < 1 << 63 else v  # BIGINT UNSIGNED > SQLite range


def _load(con: sqlite3.Connection, t: Table, data: Iterator[Any], found: list[dict[str, str]]) -> int:
    """Live rows and deleted ones. Deleted copies with the same column values (page splits leave
    moved records on the old page's free list) are merged, keeping the newest DB_TRX_ID; a copy
    identical to a live row is not a deleted row."""
    idx = columns(t)
    user = sum(1 for i in idx if not t.columns[i].system)
    trx = next((k for k, i in enumerate(idx) if t.columns[i].name == "DB_TRX_ID"), None)
    live: list[list[Any]] = []
    deleted_name = f"{t.name} [deleted]"
    seen: set[tuple[Any, ...]] = set()
    gone: dict[tuple[Any, ...], list[Any]] = {}
    for r in data:
        vals = [_cell(r.values[i]) for i in idx]
        key = tuple(vals[:user])
        if r.source == LIVE:
            seen.add(key)
            gone.pop(key, None)
            if len(live) < MAX_TABLE_ROWS:
                live.append(vals)
        elif key not in seen:
            old = gone.get(key)
            if old is None and len(gone) >= MAX_TABLE_ROWS:
                continue
            if old is None or (trx is not None and str(vals[trx]) > str(old[trx])):
                gone[key] = [*vals, r.source, r.page, r.offset]
        if len(live) >= MAX_TABLE_ROWS and len(gone) >= MAX_TABLE_ROWS:
            found.append(blocks.finding("info", "rows_limited", f"{t.name}: only the first {MAX_TABLE_ROWS} rows"))
            break
    if create(con, t.name, t, False):
        insert(con, t.name, live, found)
    names = {t.columns[i].name.lower() for i in idx}
    if {"user", "authentication_string"} <= names and live:
        found.append(blocks.finding("medium", "accounts", f"{t.name}: {len(live)} server accounts with password "
                                    "hashes (authentication_string)"))
    if gone and create(con, deleted_name, t, True):
        insert(con, deleted_name, list(gone.values()), found)
        found.append(blocks.finding("medium", "deleted_rows", f"{t.name}: {len(gone)} deleted or old row versions "
                                    f"recovered (table \"{deleted_name}\")"))
    return len(gone)


def _innodb(src: Source, con: sqlite3.Connection, found: list[dict[str, str]]) -> tuple[list[tuple[str, Any]], str]:
    try:
        space = Space(src)
        leaves, kinds = scan_leaves(space)
        tabs = sdi_tables(space)
    except InnoDBError as exc:
        raise PreviewError(str(exc)) from exc
    origin = "SDI (in the tablespace)"
    if not tabs:
        frm = _definition(src, ".frm")
        tabs, origin = ([frm], ".frm next to the file") if frm else ([], "none")
        if frm:
            ids = sorted({lf.index_id for lf in leaves})
            frm.index_id = ids[0] if ids else None  # file-per-table: the clustered index is created first
            try:
                mariadb_instant(space, frm, leaves)
            except (InnoDBError, IndexError, ValueError, StopIteration) as exc:
                found.append(blocks.finding("low", "instant_alter", f"{frm.name}: MariaDB instant ALTER metadata "
                                            f"not read ({exc}); rows of later columns may be missing"))
    props: list[tuple[str, Any]] = [("format", "InnoDB tablespace"), ("space id", space.space_id),
                                    ("page size", space.page_size), ("pages", space.pages),
                                    ("table definition", origin)]
    bad = sum(n for k, n in kinds.items() if k in T_ENCRYPTED | T_COMPRESSED)
    if bad:
        found.append(blocks.finding("medium", "pages_not_decoded", f"{bad} encrypted or page-compressed pages "
                                    "(keyring / decompression not supported); their rows are missing"))
    if not tabs:
        found.append(blocks.finding("medium", "no_definition", "no table definition: MySQL 8 keeps it in the .ibd "
                                    "(SDI), older servers and MariaDB in <table>.frm next to it; export the .frm too"))
    schema = []
    for t in tabs:
        st = Stats()
        _load(con, t, rows(space, t, leaves, MAX_VALUE, st), found)
        if st.damaged:
            found.append(blocks.finding("low", "records_damaged", f"{t.name}: {st.damaged} records not decoded"))
        if st.scrubbed:
            found.append(blocks.finding("info", "records_scrubbed", f"{t.name}: {st.scrubbed} purged records were "
                                        "zero-filled by the server (nothing to recover)"))
        for n in st.notes or ():
            found.append(blocks.finding("low", "value_incomplete", f"{t.name}: {n}"))
        if t.instant or t.n_core:
            found.append(blocks.finding("info", "instant_alter", f"{t.name}: INSTANT ADD/DROP COLUMN; values of "
                                        "dropped columns stay in old rows (see the schema)"))
        schema.append(ddl(t))
    return props, "\n\n".join(schema)


def _definition_only(src: Source, low: str) -> Iterator[Block]:
    data = src.read(0, min(src.size, MAX_DEF))
    try:
        t = parse_frm(data, _stem(src.name)) if low.endswith(".frm") else _sdi_file(data)
    except (InnoDBError, ValueError, IndexError) as exc:
        raise PreviewError(f"table definition cannot be read: {exc}") from exc
    if t is None:
        raise PreviewError("the .sdi file does not describe a table")
    yield blocks.properties("MySQL table definition", [("table", t.name), ("engine", t.engine),
                                                       ("row format", t.row_format), ("source", t.source),
                                                       ("columns", len(t.visible()))])
    cols = [[c.name, c.sql or c.type, "YES" if c.nullable else "NO", c.charset, ",".join(c.elements)]
            for c in t.columns if not c.system]
    yield blocks.table("Columns", ["Column", "Type", "Null", "Charset", "Values"], cols)
    yield blocks.text("Schema (reconstructed, not executed)", ddl(t), "sql")


def _binlog(src: Source, opts: Options) -> Iterator[Block]:
    errors: list[str] = []
    page_size = 250
    first = opts.page * page_size
    data = []
    count = 0
    truncated = False
    for event in events(src, errors):
        if first <= count < first + page_size:
            data.append([event["offset"], to_iso(event["time_ns"]) if event["time_ns"] else "",
                         event["server_id"], event["gtid"], event["op"], event.get("database", ""),
                         event.get("table", ""), event.get("row", ""), event.get("sql", event.get("version", "")),
                         *(json.dumps(event[k], ensure_ascii=False) if k in event else "" for k in ("before", "after"))])
            truncated |= bool(event.get("truncated")) or any(
                isinstance(v, str) and len(v) > blocks.MAX_CELL for v in data[-1])
        count += 1
    pages = max(1, (count + page_size - 1) // page_size)
    yield blocks.properties("MySQL / MariaDB binary log", [("records", count), ("warnings", len(errors))])
    yield blocks.nav(min(opts.page, pages - 1), pages)
    yield blocks.table("Binlog", ["Offset", "UTC", "Server", "GTID", "Operation", "Database", "Table",
                                 "Row", "SQL / version", "Before", "After"], data, truncated=truncated)
    if errors:
        yield blocks.findings("Binlog warnings", [blocks.finding("medium", "binlog", e) for e in errors])


def render(src: Source, opts: Options) -> Iterator[Block]:
    if src.read(0, 4) == MAGIC:
        yield from _binlog(src, opts)
        return
    low = src.name.lower()
    if low.endswith((".frm", ".sdi")):
        yield from _definition_only(src, low)
        return
    found: list[dict[str, str]] = []
    con = new_db()
    try:
        if low.endswith(".myd"):
            t = _definition(src, ".frm") or _definition(src, ".sdi")
            if t is None:
                raise PreviewError("MyISAM data needs its definition: <table>.frm (MariaDB, MySQL 5.x) next to "
                                   "the .MYD; MySQL 8 keeps it in <table>_<id>.sdi, open that file for the columns")
            _load(con, t, myisam_rows(src, t, found), found)
            props, schema = [("format", "MyISAM data file"), ("table definition", t.source)], ddl(t)
        else:
            props, schema = _innodb(src, con, found)
        con.set_authorizer(None)
        con.execute("PRAGMA query_only = ON")
        yield from browse(Guard(con), props, found, opts, "MySQL / MariaDB data file")
        yield blocks.text("MySQL schema (reconstructed, not executed)", schema, "sql")
    finally:
        con.close()
