# FILE: src/analizator/preview/sqldump.py
"""SQL dump preview (T-051a): load a .sql file into a private in-memory database and browse it.

Statements run one by one in an empty :memory: SQLite under an authorizer that allows only
building tables and rows (no ATTACH, PRAGMA, triggers, virtual tables, extensions), with a step
budget. SQLite dumps load fully, MySQL dumps best effort (sqldump_dialect), PostgreSQL COPY
blocks as rows. Failed statements are counted and listed, never retried in another way.
"""
import sqlite3
from collections import Counter
from collections.abc import Iterator
from typing import Any

from analizator.preview import blocks
from analizator.preview.blocks import Block
from analizator.preview.plugin import Options, PreviewError, Source, read_all
from analizator.preview.sqldump_dialect import Statement, statements
from analizator.preview.sqlite_browse import DENIED_FUNCTIONS, LIMITS, Guard, browse
from analizator.preview.text import detect

NAME = "sqldump"
KEYWORDS = (b"CREATE TABLE", b"INSERT INTO", b"COPY ", b"BEGIN TRANSACTION", b"PRAGMA ", b"-- MySQL dump",
            b"-- PostgreSQL database dump", b"create table", b"insert into")
LOAD_STEPS = 400_000_000
MAX_STATEMENTS = 2_000_000
BUILD = frozenset({sqlite3.SQLITE_CREATE_TABLE, sqlite3.SQLITE_CREATE_INDEX, sqlite3.SQLITE_CREATE_VIEW,
                   sqlite3.SQLITE_INSERT, sqlite3.SQLITE_UPDATE, sqlite3.SQLITE_DELETE, sqlite3.SQLITE_READ,
                   sqlite3.SQLITE_SELECT, sqlite3.SQLITE_FUNCTION, sqlite3.SQLITE_TRANSACTION,
                   sqlite3.SQLITE_DROP_TABLE, sqlite3.SQLITE_DROP_INDEX, sqlite3.SQLITE_DROP_VIEW,
                   sqlite3.SQLITE_ALTER_TABLE, sqlite3.SQLITE_RECURSIVE})


def probe(head: bytes, name: str) -> int:
    if head.startswith(b"SQLite format 3\x00") or sum(1 for b in head[:4096] if b < 9) > 4:
        return 0
    hit = any(k in head for k in KEYWORDS)
    if name.lower().endswith((".sql", ".dump", ".mysql", ".pgsql")):
        return 90 if hit else 40
    return 45 if hit and (b"CREATE TABLE" in head or b"create table" in head) else 0  # .txt etc. stay text


def _builder(action: int, arg1: str | None, *_: Any) -> int:
    if action not in BUILD:
        return sqlite3.SQLITE_DENY
    if action == sqlite3.SQLITE_FUNCTION and (arg1 or "").lower() in DENIED_FUNCTIONS:
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK


def _new_db() -> sqlite3.Connection:
    con = sqlite3.connect(":memory:", isolation_level=None)
    con.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, True)
    con.setconfig(sqlite3.SQLITE_DBCONFIG_TRUSTED_SCHEMA, False)
    con.execute("PRAGMA temp_store = MEMORY")
    for limit, value in LIMITS:
        con.setlimit(limit, value)
    con.set_authorizer(_builder)
    return con


def _first_word(sql: str) -> str:
    words = sql.split(None, 2)
    return " ".join(words[:2]).upper()[:40] if words else ""


def load(con: sqlite3.Connection, items: Iterator[Statement]) -> tuple[int, Counter[str], list[list[Any]]]:
    """Executes statements; returns (ok, failures by kind, first failures [line, statement, error])."""
    ok, failed, examples = 0, Counter[str](), list[list[Any]]()
    steps = [0]

    def tick() -> int:
        steps[0] += 1000
        return 1 if steps[0] > LOAD_STEPS else 0

    con.set_progress_handler(tick, 1000)
    for n, st in enumerate(items):
        if n >= MAX_STATEMENTS or steps[0] > LOAD_STEPS:
            raise PreviewError("dump too large to load (statement or step limit reached)")
        try:
            if st.rows is None:
                con.execute(st.sql)
            else:
                con.executemany(st.sql, st.rows)
            ok += 1
        except (sqlite3.Error, ValueError, OverflowError) as exc:
            if steps[0] > LOAD_STEPS:
                raise PreviewError("dump too large to load (step limit reached)") from exc
            failed[_first_word(st.sql)] += 1
            if len(examples) < 200:
                examples.append([st.line, st.sql[:300], str(exc)[:300]])
    con.set_progress_handler(None, 0)
    return ok, failed, examples


def render(src: Source, opts: Options) -> Iterator[Block]:
    data = read_all(src, opts)
    codec, guessed = detect(data[:1 << 20])
    body = data.decode(codec, errors="replace")
    con = _new_db()
    try:
        dialect, items = statements(body)
        ok, failed, examples = load(con, items)
        con.set_authorizer(None)
        con.execute("PRAGMA query_only = ON")
        props: list[tuple[str, Any]] = [("encoding", codec + (" (guessed)" if guessed else "")),
                                        ("dialect (guessed)", dialect), ("statements loaded", ok),
                                        ("statements failed", sum(failed.values()))]
        found = [blocks.finding("info", "loaded_copy", "tables below were built in memory from the dump's "
                                "CREATE/INSERT statements; the file itself is unchanged")]
        if failed:
            kinds = ", ".join(f"{k or '?'} x{v}" for k, v in failed.most_common(8))
            found.append(blocks.finding("low", "statements_failed", f"not loaded: {kinds}"))
        yield from browse(Guard(con), props, found, opts, "SQL dump")
        if examples:
            yield blocks.table("Statements not loaded", ["Line", "Statement", "Error"], examples)
    finally:
        con.close()
