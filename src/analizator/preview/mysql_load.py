# FILE: src/analizator/preview/mysql_load.py
"""Copy decoded MySQL rows into the preview's in-memory SQLite database (T-061a).

Live rows go to `<table>`, deleted / recovered ones to `[deleted] <table>` with their origin
(source, page, offset). Only data is inserted: no MySQL SQL is ever executed.
"""
import sqlite3
from collections.abc import Iterable
from typing import Any

from analizator.preview import blocks
from analizator.preview.mysql_schema import Table
from analizator.preview.sqlite_browse import quote

DELETED_EXTRA = ["_source", "_page", "_offset"]


def columns(t: Table) -> list[int]:
    """Visible columns, then the system ones (DB_ROW_ID, DB_TRX_ID, DB_ROLL_PTR)."""
    vis = t.visible()
    return vis + [i for i, c in enumerate(t.columns) if c.system]


def _names(t: Table, idx: list[int]) -> list[str]:
    out, seen = [], set()
    for i in idx:
        n = t.columns[i].name or f"column_{i}"
        while n.lower() in seen:
            n += "_"
        seen.add(n.lower())
        out.append(n)
    return out


def create(con: sqlite3.Connection, name: str, t: Table, deleted: bool) -> bool:
    cols = _names(t, columns(t)) + (DELETED_EXTRA if deleted else [])
    try:
        con.execute(f"CREATE TABLE {quote(name)} ({', '.join(quote(c) for c in cols)})")
    except sqlite3.Error:
        return False
    return True


def insert(con: sqlite3.Connection, name: str, rows: Iterable[list[Any]], found: list[dict[str, str]]) -> None:
    data = list(rows)
    if not data:
        return
    marks = ", ".join("?" * len(data[0]))
    try:
        con.executemany(f"INSERT INTO {quote(name)} VALUES ({marks})", data)
    except sqlite3.Error as exc:
        found.append(blocks.finding("low", "table_skipped", f"{name}: rows not copied ({exc})"))


def ddl(t: Table) -> str:
    lines = []
    for c in t.columns:
        if c.system:
            continue
        sql = c.sql or c.type
        extra = " NOT NULL" if not c.nullable else ""
        dropped = f"  -- dropped (instant, row version {c.version_dropped})" if c.version_dropped else ""
        lines.append(f"  `{c.name}` {sql}{extra}{dropped}")
    key = []
    for i in t.fields if t.engine.lower() == "innodb" else ():
        if t.columns[i].system:
            break
        key.append(f"`{t.columns[i].name}`")
    head = f"-- {t.engine} table, definition from {t.source}"
    if t.row_format:
        head += f", ROW_FORMAT={t.row_format}"
    if key:
        lines.append(f"  -- clustered index key: ({', '.join(key)})")
    body = ",\n".join(lines)
    return f"{head}\nCREATE TABLE `{t.name}` (\n{body}\n);" + "".join(f"\n-- {n}" for n in t.notes)
