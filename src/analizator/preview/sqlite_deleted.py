# FILE: src/analizator/preview/sqlite_deleted.py
"""Glue between the SQLite preview and deleted-record recovery (T-051b).

Reads table layouts from the open in-memory copy (before the read-only Guard is installed),
lists page versions that are no longer current (-wal frames, database pages the -wal replaced),
runs sqlite_recover and turns the result into extra browsable tables "[deleted] <table>".
"""
import sqlite3
from typing import Any

from analizator.preview.sqlite_recover import Found, TableInfo, recover
from analizator.preview.sqlite_wal import frames

PREFIX = "[deleted] "
META = ["_source_", "_page_", "_offset_", "_rowid_"]
Extra = tuple[str, list[str], list[list[Any]]]


def table_infos(con: sqlite3.Connection) -> list[TableInfo]:
    out = []
    rows = con.execute("SELECT name, rootpage, sql FROM sqlite_master WHERE type = 'table'").fetchall()
    for name, root, sql in rows:
        if not isinstance(root, int) or root <= 0 or "WITHOUT ROWID" in (sql or "").upper():
            continue
        try:
            info = con.execute(f"PRAGMA table_info(\"{name.replace(chr(34), chr(34) * 2)}\")").fetchall()
        except sqlite3.Error:
            continue
        pks = [r for r in info if r[5]]
        alias = pks[0][0] if len(pks) == 1 and str(pks[0][2]).upper() == "INTEGER" else -1
        out.append(TableInfo(name, root, [r[1] for r in info], alias))
    return out


def older_pages(original: bytes, current: bytes, wal: bytes | None) -> list[tuple[str, int, bytes]]:
    out: list[tuple[str, int, bytes]] = []
    if not wal:
        return out
    ps, chain = frames(wal)
    for i, (pgno, _commit, page) in enumerate(chain, 1):
        if current[(pgno - 1) * ps:pgno * ps] != page:
            out.append((f"-wal frame {i}", pgno, page))
    for pgno in range(1, len(original) // ps + 1 if ps else 1):
        page = original[(pgno - 1) * ps:pgno * ps]
        if page != current[(pgno - 1) * ps:pgno * ps]:
            out.append(("db page (before -wal)", pgno, page))
    return out


def _with_rowid(t: TableInfo | None, f: Found) -> list[Any]:
    values = list(f.record.values)
    if t is not None and 0 <= t.alias < len(values) and values[t.alias] is None and f.record.rowid is not None:
        values[t.alias] = f.record.rowid
    return values


def deleted_tables(con: sqlite3.Connection, tables: list[TableInfo], current: bytes, original: bytes,
                   wal: bytes | None) -> tuple[list[Extra], bool]:
    by_name = {t.name: t for t in tables}

    def is_live(table: str, rowid: int, values: list[Any]) -> bool:
        t = by_name.get(table)
        if t is None:
            return False
        try:
            row = con.execute(f"SELECT * FROM \"{table.replace(chr(34), chr(34) * 2)}\" WHERE rowid = ?",
                              (rowid,)).fetchone()
        except sqlite3.Error:
            return False
        rec = values.copy()
        if 0 <= t.alias < len(rec) and rec[t.alias] is None:
            rec[t.alias] = rowid
        return row is not None and list(row)[:len(rec)] == rec

    found, complete = recover(current, tables, is_live, older_pages(original, current, wal))
    groups: dict[str, list[list[Any]]] = {}
    for f in found:
        t = by_name.get(f.table)
        offset = f"{f.record.offset}" + (f" ({f.record.lost} leading columns lost)" if f.record.lost else "")
        groups.setdefault(f.table, []).append([f.source, f.page, offset, f.record.rowid, *_with_rowid(t, f)])
    out: list[Extra] = []
    for name, rows in groups.items():
        t = by_name.get(name)
        width = max(len(r) for r in rows) - len(META)
        cols = t.columns if t is not None else [f"c{i}" for i in range(1, width + 1)]
        out.append((PREFIX + name, META + cols, [r + [None] * (len(META) + len(cols) - len(r)) for r in rows]))
    return out, complete
