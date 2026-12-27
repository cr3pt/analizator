"""Case-local previews from interrupted disk scans; never authoritative results."""
import json
import sqlite3
import time
from collections.abc import Iterable
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Any

from analizator.private_output import check_destination, private_file
from analizator.scan_live import COLUMNS

NAME = "scan-interrupted.db"
PAGE = 500


@contextmanager
def _store(directory: Path, *, write: bool):
    path = directory / NAME
    if write:
        check_destination(str(path))
        private_file(path)
    elif not path.exists():
        yield None
        return
    if path.is_symlink() or not path.is_file():
        raise ValueError("Invalid interrupted scan database")
    with closing(sqlite3.connect(path.resolve().as_uri() + ("?mode=rw" if write else "?mode=ro"), uri=True,
                                 timeout=1)) as db:
        db.execute("PRAGMA trusted_schema = OFF")
        if write:
            db.executescript(
                "CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY, title TEXT NOT NULL, "
                "created_ns INTEGER NOT NULL);"
                "CREATE TABLE IF NOT EXISTS previews (run INTEGER NOT NULL, key TEXT NOT NULL, "
                "alert INTEGER NOT NULL, payload TEXT NOT NULL, PRIMARY KEY(run,key));"
                "CREATE INDEX IF NOT EXISTS idx_previews_alert ON previews(run,alert);"
            )
        yield db


def remember(directory: Path, title: str, rows: Iterable[dict[str, Any]]) -> int:
    """Archive only previews whose exact key is absent from authoritative case results."""
    database = directory / "case.db"
    with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True, timeout=1)) as case:
        case.execute("PRAGMA trusted_schema = OFF")

        def unsaved():
            for row in rows:
                payload = json.dumps([*(row[k] for k in COLUMNS), row["module"], row["review_key"], row["detail"]],
                                     ensure_ascii=False, separators=(",", ":"))
                key = row["review_key"]
                if not case.execute("SELECT 1 FROM artifacts WHERE review_key=?", (key,)).fetchone():
                    yield key, int(row["severity"] in {"critical", "high", "medium"}), payload

        candidates = iter(unsaved())
        first = next(candidates, None)
        if first is None:
            return 0
        with _store(directory, write=True) as db:
            assert db is not None
            with db:
                run = db.execute("INSERT INTO scans(title,created_ns) VALUES (?,?)",
                                 (title[:512], time.time_ns())).lastrowid
                q = "INSERT INTO previews VALUES (?,?,?,?)"
                db.execute(q, (run, *first))
                cur = db.executemany(q, ((run, *item) for item in candidates))
                return 1 + cur.rowcount


def history(directory: Path, *, alerts: bool = False, offset: int = 0) -> list[tuple[int, str, int]]:
    with _store(directory, write=False) as db:
        if db is None:
            return []
        where = "WHERE id IN (SELECT run FROM previews WHERE alert=1)" if alerts else ""
        return list(db.execute(f"SELECT id,title,created_ns FROM scans {where} ORDER BY id DESC LIMIT ? OFFSET ?",
                               (PAGE, offset)))


def page(directory: Path, run: int, *, alerts: bool = False, offset: int = 0) -> list[dict[str, str]]:
    with _store(directory, write=False) as db:
        if db is None:
            return []
        where = " AND alert=1" if alerts else ""
        values = db.execute(f"SELECT payload FROM previews WHERE run=?{where} ORDER BY rowid LIMIT ? OFFSET ?",
                            (run, PAGE, offset))
        out = []
        for (payload,) in values:
            if len(payload) > 25000:
                raise ValueError("Invalid interrupted scan preview")
            row = json.loads(payload)
            if type(row) is not list or len(row) != 7 or not all(type(v) is str for v in row):
                raise ValueError("Invalid interrupted scan preview")
            out.append(dict(zip((*COLUMNS, "module", "review_key", "detail"), row, strict=True)))
        return out
