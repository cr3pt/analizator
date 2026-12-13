# FILE: src/analizator/preview/sqlite.py
"""SQLite preview (T-044i): tables, schema and rows from an in-memory copy, read-only.

The database (with its -wal applied in memory when valid) is deserialized into a private
in-memory connection: defensive, trusted_schema off, query_only, a progress handler that
stops runaway queries. The evidence file is never opened by SQLite, so nothing is checkpointed.
"""
import sqlite3
import struct
from collections.abc import Iterator
from typing import Any

from analizator.artifacts.sqlite_mem import SQLITE_MAGIC, ArtifactDbError, open_bytes
from analizator.preview import blocks
from analizator.preview.blocks import MAX_COLS, MAX_ROWS, Block
from analizator.preview.plugin import Options, PreviewError, Source, read_all
from analizator.preview.sqlite_wal import apply_wal

NAME = "sqlite"
MAX_STEPS = 50_000_000  # VM steps per query before it is interrupted
STEP = 1000
SUFFIXES = (".db", ".sqlite", ".sqlite3", ".sqlitedb", ".storedata")


def probe(head: bytes, name: str) -> int:
    return 95 if head.startswith(SQLITE_MAGIC) else 0


def header(data: bytes) -> list[tuple[str, Any]]:
    if len(data) < 100:
        return []
    page = struct.unpack(">H", data[16:18])[0]
    fields = struct.unpack(">IIIIIIIIII", data[28:68])
    enc = {1: "UTF-8", 2: "UTF-16le", 3: "UTF-16be"}.get(struct.unpack(">I", data[56:60])[0], "?")
    return [("page size", 65536 if page == 1 else page), ("pages (header)", fields[0]),
            ("freelist pages", fields[2]), ("journal mode", "WAL" if data[18] == 2 else "rollback"),
            ("text encoding", enc), ("user_version", struct.unpack(">i", data[60:64])[0]),
            ("application_id", struct.unpack(">i", data[68:72])[0]),
            ("written by SQLite", struct.unpack(">I", data[96:100])[0])]


def _sidecar(src: Source, suffix: str, opts: Options) -> bytes | None:
    sibling = getattr(src, "sibling", None)
    other = sibling(suffix) if sibling is not None else None
    return None if other is None else read_all(other, opts)


def _quote(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _rows(con: sqlite3.Connection, table: str) -> tuple[list[str], list[list[Any]], bool]:
    for sql in (f"SELECT rowid AS _rowid_, * FROM {_quote(table)}", f"SELECT * FROM {_quote(table)}"):
        try:
            cur = con.execute(sql + f" LIMIT {MAX_ROWS + 1}")
            break
        except sqlite3.Error:
            continue
    else:
        raise PreviewError(f"table {table!r} cannot be read")
    cols = [d[0] for d in cur.description][:MAX_COLS]
    rows = [list(r)[:MAX_COLS] for r in cur.fetchall()]
    return cols, rows[:MAX_ROWS], len(rows) > MAX_ROWS


def _count(con: sqlite3.Connection, table: str) -> int | str:
    try:
        return int(con.execute(f"SELECT count(*) FROM {_quote(table)}").fetchone()[0])
    except sqlite3.Error as exc:
        return f"error: {exc}"


def render(src: Source, opts: Options) -> Iterator[Block]:
    data = read_all(src, opts)
    props: list[tuple[str, Any]] = header(data)
    found: list[dict[str, str]] = []
    wal = _sidecar(src, "-wal", opts)
    if wal:
        res = apply_wal(data, wal, opts.max_bytes)
        if res is None:
            found.append(blocks.finding("low", "wal_unusable", f"-wal file ({len(wal)} bytes) is not valid; ignored"))
        else:
            data = res.data
            props.append(("-wal frames applied", res.frames))
            found.append(blocks.finding("info", "wal_applied", f"{res.frames} committed frames from the -wal file are "
                                        f"shown ({res.ignored} uncommitted/invalid frames ignored)"))
    journal = _sidecar(src, "-journal", opts)
    if journal:
        found.append(blocks.finding("info", "rollback_journal", f"-journal file present ({len(journal)} bytes): "
                                    "older page versions not shown"))
    if len(data) > 19 and data[18:20] == b"\x02\x02":
        data = data[:18] + b"\x01\x01" + data[20:]  # in-memory copy: read as rollback mode
    try:
        con = open_bytes(data)
    except ArtifactDbError as exc:
        raise PreviewError(str(exc)) from exc
    steps = [0]

    def progress() -> int:
        steps[0] += STEP
        return 1 if steps[0] > MAX_STEPS else 0

    con.set_progress_handler(progress, STEP)
    con.row_factory = None
    try:
        yield from _body(con, props, found, opts, steps)
    finally:
        con.close()


def _body(con: sqlite3.Connection, props: list[tuple[str, Any]], found: list[dict[str, str]],
          opts: Options, steps: list[int]) -> Iterator[Block]:
    schema = con.execute("SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name").fetchall()
    tables = [r[1] for r in schema if r[0] == "table"]
    triggers = [r for r in schema if r[0] == "trigger"]
    if triggers:
        found.append(blocks.finding("info", "triggers", f"{len(triggers)} triggers (never fired: read-only copy)"))
    counts = []
    for t in tables[:500]:
        steps[0] = 0
        counts.append([t, _count(con, t)])
    yield blocks.properties("SQLite database", props + [("objects in schema", len(schema))])
    yield blocks.findings("Findings", found)
    yield blocks.table("Tables", ["Table", "Rows"], counts)
    if tables:
        index = min(opts.page, len(tables) - 1)
        yield blocks.nav(index, len(tables), "table")
        steps[0] = 0
        cols, rows, truncated = _rows(con, tables[index])
        yield blocks.table(f"Table: {tables[index]}", cols, rows, truncated)
    yield blocks.text("Schema (SQL, not executed)", "\n\n".join(f"-- {r[0]} {r[1]}\n{r[3] or ''}" for r in schema),
                      "sql")
