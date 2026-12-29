# FILE: src/analizator/artifacts/sqlite_mem.py
"""Open a SQLite database from evidence BYTES, in memory and read-only (no file, no WAL).

Hostile databases: defensive=ON, trusted_schema=OFF, query_only=ON, temp_store=MEMORY.
A "-wal" sidecar is NOT applied (uncommitted rows are missed; documented limitation).
"""
import sqlite3
from collections.abc import Iterable
from typing import Any, Protocol

from analizator.contracts.protocols import FileSystem

MAX_DB = 256 * 1024 * 1024
CHUNK = 1 << 20
SQLITE_MAGIC = b"SQLite format 3\x00"


class ArtifactDbError(ValueError):
    pass


def read_all(fs: FileSystem, path: str, size: int, limit: int = MAX_DB) -> bytes:
    if size > limit:
        raise ArtifactDbError(f"{path}: {size} bytes exceeds {limit}")
    parts, offset = [], 0
    while offset < size:
        data = fs.read(path, offset, min(CHUNK, size - offset))
        if not data:
            raise ArtifactDbError(f"{path}: short read at {offset}")
        parts.append(data)
        offset += len(data)
    return b"".join(parts)


def open_bytes(data: bytes) -> sqlite3.Connection:
    if not data.startswith(SQLITE_MAGIC):
        raise ArtifactDbError("not a SQLite database")
    con = sqlite3.connect(":memory:")
    try:
        con.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, True)
        con.setconfig(sqlite3.SQLITE_DBCONFIG_TRUSTED_SCHEMA, False)
        con.deserialize(data)
        con.execute("PRAGMA query_only = ON")
        con.execute("PRAGMA temp_store = MEMORY")
    except sqlite3.Error as exc:
        con.close()
        raise ArtifactDbError(f"cannot open database: {exc}") from exc
    con.row_factory = sqlite3.Row
    return con


class QueryDb(Protocol):
    def execute(self, query: str, /) -> Iterable[Any]: ...


def columns(con: QueryDb, table: str) -> set[str]:
    return {r[1] for r in con.execute(f"PRAGMA table_info({table!r})")}


def text(v: Any, limit: int = 2048) -> str | None:
    """Database values are hostile: keep str, decode bytes, cap length."""
    if v is None:
        return None
    if isinstance(v, bytes):
        v = v.decode("utf-8", "backslashreplace")
    return str(v)[:limit]
