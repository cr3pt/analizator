"""Read the application case database after SQLite has resolved any interrupted commit."""
import sqlite3
from collections.abc import Iterable, Iterator
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Any


def _recover(path: Path) -> None:
    # Never replay a journal against an alias, an image or a database supplied by a query.
    journal = path.with_name("case.db-journal")
    for item in (path, journal):
        if item.is_symlink() or not item.is_file() or item.stat().st_nlink != 1:
            raise ValueError(f"Cannot safely recover {path}. Check the case database and rollback journal.")
    with path.open("rb") as f:
        header = f.read(20)
    if not header.startswith(b"SQLite format 3\0") or header[18:20] != b"\x01\x01":
        raise ValueError(f"Cannot recover {path}: expected a rollback-journal case database.")
    # SQLite checks locks and journal validity itself. No CREATE, migration,
    # manual sidecar removal or caller-provided SQL on this connection.
    with closing(sqlite3.connect(path.absolute().as_uri() + "?mode=rw", uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA schema_version").fetchone()


@contextmanager
def case_snapshot(directory: str | Path) -> Iterator[sqlite3.Connection]:
    """Resolve a hot journal before exposing a stable read-only transaction."""
    path = Path(directory) / "case.db"
    if not path.is_file():
        raise ValueError(f"no case database in {directory}")
    uri = path.resolve().as_uri() + "?mode=ro"
    for attempt in range(2):
        started = False
        try:
            with closing(sqlite3.connect(uri, uri=True)) as db:
                db.row_factory = sqlite3.Row
                db.execute("PRAGMA trusted_schema=OFF")
                db.execute("PRAGMA query_only=ON")
                db.execute("BEGIN")
                db.execute("PRAGMA schema_version").fetchone()
                started = True
                yield db
                return
        except sqlite3.Error as exc:
            if started or attempt or getattr(exc, "sqlite_errorcode", None) != sqlite3.SQLITE_READONLY_ROLLBACK:
                raise
        try:
            _recover(path)
        except (sqlite3.Error, OSError) as exc:
            raise ValueError(
                f"SQLite needs to roll back an interrupted transaction in {path}. "
                f"Check write access to the case folder and database. Keep case.db-journal with case.db. "
                f"Recovery failed: {exc}"
            ) from exc


def case_rows(directory: str | Path, sql: str, args: Iterable[Any] = ()) -> Iterator[sqlite3.Row]:
    with case_snapshot(directory) as db:
        yield from db.execute(sql, tuple(args))
