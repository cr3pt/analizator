"""Private per-case history. Only the trusted host writes verified reports."""
import json
import os
import re
import sqlite3
import stat
import time
from contextlib import contextmanager
from pathlib import Path

from analizator.private_output import check_destination, private_file
from analizator.vm.protocol import MAX_REPLY

NAME = "vm-history.db"
ATTEMPT = re.compile(r"[0-9a-f]{32}")
LIMIT = 2000
STATES = ("complete", "partial", "failed", "cancelled")


def _path(case: Path) -> Path:
    if case.is_symlink() or not case.is_dir() or not (case / "case.db").is_file():
        raise ValueError("VM history requires an existing case directory")
    path = case / NAME
    if path.is_symlink():
        raise ValueError("VM history must not be a symlink")
    return path


@contextmanager
def _connect(path, *, write=False, create=False):
    if create:
        check_destination(str(path))
        private_file(path)
    mode = path.lstat().st_mode
    if not stat.S_ISREG(mode) or (os.name == "posix" and mode & 0o077):
        raise ValueError("VM history is not a private regular file")
    try:
        db = sqlite3.connect(path.resolve().as_uri() + ("?mode=rw" if write else "?mode=ro"), uri=True)
    except sqlite3.Error as exc:
        raise ValueError("cannot open VM case history") from exc
    db.row_factory = sqlite3.Row
    try:
        db.execute("PRAGMA trusted_schema = OFF")
        if create:
            db.execute("""
                CREATE TABLE IF NOT EXISTS attempts (
                    id TEXT PRIMARY KEY, source TEXT NOT NULL, file_path TEXT NOT NULL,
                    sha256 TEXT NOT NULL, partition_no INTEGER NOT NULL, volume INTEGER NOT NULL,
                    snapshot TEXT, shadow INTEGER, started_ns INTEGER NOT NULL,
                    ended_ns INTEGER, status TEXT NOT NULL, report TEXT
                )
            """)
        if not write:
            db.execute("PRAGMA query_only = ON")
        with db:
            yield db
    except sqlite3.Error as exc:
        raise ValueError("cannot read or write VM case history") from exc
    finally:
        db.close()


def start(case: Path, attempt: str, *, image: str, path: str, digest: str, partition: int,
          volume: int, snapshot: str | None, shadow: int | None):
    if not ATTEMPT.fullmatch(attempt):
        raise ValueError("invalid VM attempt identifier")
    with _connect(_path(case), write=True, create=True) as db:
        db.execute("INSERT INTO attempts VALUES (?,?,?,?,?,?,?,?,?,NULL,'pending',NULL)",
                   (attempt, image, path, digest, partition, volume, snapshot, shadow, time.time_ns()))


def finish(case: Path, attempt: str, status: str, report: dict | None = None):
    if status not in STATES or (status in ("complete", "partial")) != (report is not None):
        raise ValueError("invalid VM history state")
    content = json.dumps(report, ensure_ascii=True, separators=(",", ":")) if report is not None else None
    if content is not None and len(content) > MAX_REPLY:
        raise ValueError("VM history report exceeds limit")
    path = _path(case)
    if not path.exists():
        return
    with _connect(path, write=True) as db:
        db.execute("UPDATE attempts SET ended_ns=?, status=?, report=? WHERE id=? AND status='pending'",
                   (time.time_ns(), status, content, attempt))


def rows(case: Path) -> list[dict]:
    path = _path(case)
    if not path.exists():
        return []
    with _connect(path) as db:
        return [dict(row) for row in db.execute(
            "SELECT id,source,file_path,sha256,partition_no,volume,snapshot,shadow,started_ns,status "
            "FROM attempts ORDER BY started_ns DESC LIMIT ?", (LIMIT,))]


def result(case: Path, attempt: str) -> dict | None:
    with _connect(_path(case)) as db:
        row = db.execute("SELECT report FROM attempts WHERE id=?", (attempt,)).fetchone()
        content = row["report"] if row else None
        if not content:
            return None
        if not isinstance(content, str) or len(content) > MAX_REPLY:
            raise ValueError("invalid saved VM report")
        try:
            return json.loads(content)
        except (ValueError, RecursionError) as exc:
            raise ValueError("invalid saved VM report") from exc
