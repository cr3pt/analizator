# FILE: src/analizator/preview/sqlite_browse.py
"""Database browser blocks (T-051a): table list, row pages, a read-only SELECT of the analyst.

Works on a private in-memory connection (evidence copy or a loaded .sql dump). guard() makes it
safe for hostile schemas and analyst queries: an authorizer that allows only reading (SELECT,
READ, plain functions, WITH RECURSIVE), query_only, size limits and a VM step budget.
"""
import itertools
import sqlite3
from collections.abc import Iterator
from typing import Any

from analizator.preview import blocks
from analizator.preview.blocks import MAX_COLS, Block
from analizator.preview.plugin import Options, PreviewError

MAX_STEPS = 50_000_000  # VM steps per query before it is interrupted
STEP = 1000
PAGE_ROWS = 1000
MAX_QUERY = 8000
READ_ONLY = frozenset({sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION,
                       sqlite3.SQLITE_RECURSIVE})
DENIED_FUNCTIONS = frozenset({"load_extension", "fts3_tokenizer", "readfile", "writefile", "edit", "sqlite_offset"})
LIMITS = ((sqlite3.SQLITE_LIMIT_LENGTH, 16 << 20), (sqlite3.SQLITE_LIMIT_SQL_LENGTH, 1 << 20),
          (sqlite3.SQLITE_LIMIT_ATTACHED, 0))


def read_only(action: int, arg1: str | None, _arg2: str | None, _db: str | None, _trig: str | None) -> int:
    if action not in READ_ONLY:
        return sqlite3.SQLITE_DENY
    if action == sqlite3.SQLITE_FUNCTION and (arg1 or "").lower() in DENIED_FUNCTIONS:
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK


class Guard:
    """Step budget shared by all queries of one preview; reset() before each query."""

    def __init__(self, con: sqlite3.Connection) -> None:
        self.con, self.steps = con, 0
        for limit, value in LIMITS:
            con.setlimit(limit, value)
        con.set_authorizer(read_only)
        con.set_progress_handler(self._tick, STEP)
        con.row_factory = None

    def _tick(self) -> int:
        self.steps += STEP
        return 1 if self.steps > MAX_STEPS else 0

    def reset(self) -> None:
        self.steps = 0


def quote(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def check_query(query: str) -> str:
    q = query.strip().rstrip(";").strip()
    if len(q) > MAX_QUERY or "\x00" in q:
        raise PreviewError("query too long or contains NUL")
    return q


def _page(cur: sqlite3.Cursor, offset: int) -> tuple[list[str], list[list[Any]], bool]:
    cols = [d[0] for d in cur.description or ()][:MAX_COLS]
    it = itertools.islice(cur, offset, offset + PAGE_ROWS + 1)
    rows = [list(r)[:MAX_COLS] for r in it]
    return cols, rows[:PAGE_ROWS], len(rows) > PAGE_ROWS


def table_page(g: Guard, table: str, offset: int) -> tuple[list[str], list[list[Any]], bool]:
    for sql in (f"SELECT rowid AS _rowid_, * FROM {quote(table)}", f"SELECT * FROM {quote(table)}"):
        g.reset()
        try:
            cur = g.con.execute(f"{sql} LIMIT {PAGE_ROWS + 1} OFFSET {offset}")
            break
        except sqlite3.Error:
            continue
    else:
        raise PreviewError(f"table {table!r} cannot be read")
    return _page(cur, 0)


def count(g: Guard, table: str) -> int | str:
    g.reset()
    try:
        return int(g.con.execute(f"SELECT count(*) FROM {quote(table)}").fetchone()[0])
    except sqlite3.Error as exc:
        return f"error: {exc}"


def _query_blocks(g: Guard, query: str, offset: int) -> Iterator[Block]:
    g.reset()
    try:
        cols, rows, more = _page(g.con.execute(query), offset)
    except sqlite3.Error as exc:  # analyst typo or a denied action: show why, keep the rest
        yield blocks.error(f"query failed: {exc}")
        yield blocks.cursor(offset, 0, -1, False, query)
        return
    yield blocks.cursor(offset, len(rows), -1 if more else offset + len(rows), more, query)
    yield blocks.table("Query result", cols, rows, more)


Extra = tuple[str, list[str], list[list[Any]]]


def _extra_page(opts: Options, name: str, cols: list[str], rows: list[list[Any]]) -> Iterator[Block]:
    """A table computed in the worker (recovered records): sliced here, no SQL."""
    part = rows[opts.offset:opts.offset + PAGE_ROWS]
    more = opts.offset + PAGE_ROWS < len(rows)
    yield blocks.cursor(opts.offset, len(part), len(rows), more, "", "")
    yield blocks.table(f"Table: {name}", cols, part, more)


def browse(g: Guard, props: list[tuple[str, Any]], found: list[dict[str, str]], opts: Options,
           title: str, extra: list[Extra] | None = None) -> Iterator[Block]:
    g.reset()
    schema = g.con.execute("SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name").fetchall()
    tables = [r[1] for r in schema if r[0] in ("table", "view")]
    triggers = [r for r in schema if r[0] == "trigger"]
    if triggers:
        found.append(blocks.finding("info", "triggers", f"{len(triggers)} triggers (never fired: read-only copy)"))
    tables = tables[:500]
    counts = [[t, count(g, t)] for t in tables]
    extra = extra or []
    counts += [[name, len(rows)] for name, _cols, rows in extra]
    yield blocks.properties(title, props + [("objects in schema", len(schema))])
    yield blocks.findings("Findings", found)
    yield blocks.table("Tables", ["Table", "Rows"], counts)
    if counts:
        index = min(opts.page, len(counts) - 1)
        yield blocks.nav(index, len(counts), "table")
        query = check_query(opts.query)
        if index >= len(tables) and not query:
            yield from _extra_page(opts, *extra[index - len(tables)])
        elif query:
            yield from _query_blocks(g, query, opts.offset)
        else:
            cols, rows, more = table_page(g, tables[index], opts.offset)
            total = counts[index][1] if index < len(counts) and type(counts[index][1]) is int else -1
            yield blocks.cursor(opts.offset, len(rows), total, more, "", tables[index])
            yield blocks.table(f"Table: {tables[index]}", cols, rows, more)
    yield blocks.text("Schema (SQL, not executed)", "\n\n".join(f"-- {r[0]} {r[1]}\n{r[3] or ''}" for r in schema),
                      "sql")
