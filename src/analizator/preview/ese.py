# FILE: src/analizator/preview/ese.py
"""ESE / JET Blue databases (T-051c): SRUM (SRUDB.dat), WebCacheV01.dat, Windows.edb, ...

Own parser (ese_pages, ese_record, ese_db), pages read on demand from the evidence. The tables
are copied into a private in-memory SQLite database and shown with the same browser as SQLite
(row pages, read-only SELECT). Transaction logs (.log) are not replayed.
"""
import sqlite3
from collections.abc import Iterator
from typing import Any

from analizator.preview import blocks
from analizator.preview.blocks import Block
from analizator.preview.ese_db import catalog, rows
from analizator.preview.ese_pages import SIGNATURE, EseError, Pages, read_header
from analizator.preview.plugin import Options, PreviewError, Source
from analizator.preview.sqldump import new_db
from analizator.preview.sqlite_browse import Guard, browse, quote

NAME = "ese"
MAX_TABLE_ROWS = 200_000
STATES = {1: "just created", 2: "dirty shutdown", 3: "clean shutdown", 4: "being converted", 5: "force detach"}
SRUM = {"{973F5D5C-1D90-4944-BE8E-24B94231A174}": "SRUM network data usage",
        "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}": "SRUM application resource usage",
        "{DD6636C4-8929-4683-974E-22C046A43763}": "SRUM network connectivity",
        "{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}": "SRUM energy usage",
        "{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}LT": "SRUM energy usage (long term)",
        "{5C8CF1C7-7257-4F13-B223-970EF5939312}": "SRUM application timeline",
        "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA86}": "SRUM push notifications",
        "{DA73FB89-2BEA-4DDC-86B8-6E048C6DA477}": "SRUM energy estimation",
        "{7ACBBAA3-D029-4BE4-9A7A-0885927F1D8F}": "SRUM vfuprov",
        "SruDbIdMapTable": "SRUM id -> application/user (IdBlob)"}


def probe(head: bytes, name: str) -> int:
    return 95 if head[4:8] == SIGNATURE and len(head) >= 668 else 0


def _load(con: sqlite3.Connection, pages: Pages, found: list[dict[str, str]]) -> list[tuple[str, Any]]:
    notes: list[tuple[str, Any]] = []
    for t in catalog(pages):
        cols = [c.name or f"column_{c.id}" for c in t.columns] or ["_empty_"]
        if len(set(cols)) != len(cols):
            cols = [f"{n}_{c.id}" for n, c in zip(cols, t.columns, strict=False)]
        try:
            con.execute(f"CREATE TABLE {quote(t.name)} ({', '.join(quote(c) for c in cols)})")
        except sqlite3.Error as exc:
            found.append(blocks.finding("low", "table_skipped", f"{t.name}: {exc}"))
            continue
        try:
            data = list(rows(pages, t, MAX_TABLE_ROWS + 1))
        except EseError as exc:
            found.append(blocks.finding("low", "table_damaged", f"{t.name}: {exc} (rows read so far kept)"))
            data = []
        if len(data) > MAX_TABLE_ROWS:
            found.append(blocks.finding("info", "rows_limited", f"{t.name}: only the first {MAX_TABLE_ROWS} rows"))
        marks = ", ".join("?" * len(cols))
        try:
            con.executemany(f"INSERT INTO {quote(t.name)} VALUES ({marks})",
                            [r if t.columns else [None] for r in data[:MAX_TABLE_ROWS]])
        except sqlite3.Error as exc:
            found.append(blocks.finding("low", "table_skipped", f"{t.name}: rows not copied ({exc})"))
        if t.name in SRUM:
            notes.append((t.name, SRUM[t.name]))
    return notes


def render(src: Source, opts: Options) -> Iterator[Block]:
    try:
        header = read_header(src)
    except EseError as exc:
        raise PreviewError(str(exc)) from exc
    pages = Pages(src, header)
    found: list[dict[str, str]] = []
    if header.state != 3:
        found.append(blocks.finding("medium", "not_clean_shutdown", f"database state: "
                                    f"{STATES.get(header.state, header.state)}; recent changes may be only in "
                                    "the transaction logs (.log), which are not read"))
    props: list[tuple[str, Any]] = [("format", f"0x{header.version:x} revision 0x{header.revision:x}"),
                                    ("page size", header.page_size), ("pages", header.pages),
                                    ("state", STATES.get(header.state, header.state))]
    con = new_db()
    try:
        try:
            props += _load(con, pages, found)
        except EseError as exc:
            raise PreviewError(f"catalog cannot be read: {exc}") from exc
        con.set_authorizer(None)
        con.execute("PRAGMA query_only = ON")
        yield from browse(Guard(con), props, found, opts, "ESE database")
    finally:
        con.close()
