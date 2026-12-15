# FILE: src/analizator/preview/sqlite.py
"""SQLite preview (T-044i, browser T-051a): tables, schema and row pages from an in-memory copy.

The database (with its -wal applied in memory when valid) is deserialized into a private
in-memory connection: defensive, trusted_schema off, query_only; sqlite_browse.Guard adds a
read-only authorizer and a step budget. The evidence file is never opened by SQLite, so nothing
is checkpointed.
"""
import struct
from collections.abc import Iterator
from typing import Any

from analizator.artifacts.sqlite_mem import SQLITE_MAGIC, ArtifactDbError, open_bytes
from analizator.preview import blocks
from analizator.preview.blocks import Block
from analizator.preview.plugin import Options, PreviewError, Source, read_all
from analizator.preview.sqlite_browse import Guard, browse
from analizator.preview.sqlite_deleted import deleted_tables, table_infos
from analizator.preview.sqlite_wal import apply_wal

NAME = "sqlite"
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


def render(src: Source, opts: Options) -> Iterator[Block]:
    data = read_all(src, opts)
    props: list[tuple[str, Any]] = header(data)
    found: list[dict[str, str]] = []
    original = data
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
    try:
        extra, complete = deleted_tables(con, table_infos(con), data, original, wal)
        if not complete:
            found.append(blocks.finding("info", "deleted_scan_limited", "deleted-record search stopped at its "
                                        "size/time limit; some free space was not examined"))
        if extra:
            n = sum(len(rows) for _name, _cols, rows in extra)
            found.append(blocks.finding("medium", "deleted_records", f"{n} deleted or older record versions "
                                        "recovered (freeblocks, free page space, freelist, -wal); see the "
                                        "[deleted] tables"))
        yield from browse(Guard(con), props, found, opts, "SQLite database", extra)
    finally:
        con.close()
