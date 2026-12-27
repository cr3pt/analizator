"""Private drafts remain available if a scan never publishes the exact reviewed artifact."""
import re
import sqlite3
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path

from analizator.private_output import private_file

NAME = "scan-review.db"
IMPORTANT = "ważne"
FOR_EXPORT = "do eksportu"
NOTE_LIMIT = 10_000
KEY = re.compile(r"[0-9a-f]{32}")


@dataclass(frozen=True)
class Review:
    key: str
    path: str
    kind: str
    note: str
    important: bool
    export: bool
    author: str


@contextmanager
def _drafts(directory: Path, *, write: bool):
    path = directory / NAME
    if write:
        private_file(path)
    elif not path.exists():
        yield None
        return
    if path.is_symlink() or not path.is_file():
        raise ValueError("Invalid live review database")
    with closing(sqlite3.connect(path.resolve().as_uri() + ("?mode=rw" if write else "?mode=ro"), uri=True,
                                 timeout=1)) as db:
        db.execute("PRAGMA trusted_schema = OFF")
        if write:
            db.execute("CREATE TABLE IF NOT EXISTS reviews (key TEXT PRIMARY KEY, path TEXT, kind TEXT, "
                       "note TEXT, important INTEGER, export INTEGER, author TEXT)")
        yield db


def list_reviews(directory: Path, key: str | None = None) -> list[Review]:
    with _drafts(directory, write=False) as db:
        if db is None:
            return []
        rows = db.execute("SELECT * FROM reviews ORDER BY rowid") if key is None else db.execute(
            "SELECT * FROM reviews WHERE key=?", (key,))
        return [Review(k, path, kind, note, bool(important), bool(export), author)
                for k, path, kind, note, important, export, author in rows]


def save_review(directory: Path, draft: Review) -> None:
    if (not KEY.fullmatch(draft.key) or len(draft.note) > NOTE_LIMIT
            or any(ord(c) < 32 and c not in "\t\n" for c in draft.note)):
        raise ValueError("Invalid live review")
    with _drafts(directory, write=True) as db:
        assert db is not None
        with db:
            if not (draft.note.strip() or draft.important or draft.export):
                db.execute("DELETE FROM reviews WHERE key=?", (draft.key,))
            else:
                db.execute("INSERT OR REPLACE INTO reviews VALUES(?,?,?,?,?,?,?)",
                           (draft.key, draft.path, draft.kind, draft.note.strip(),
                            draft.important, draft.export, draft.author))


def remove_applied(directory: Path, draft: Review) -> None:
    # Do not delete an edit another window saved after this apply began.
    with _drafts(directory, write=True) as db:
        assert db is not None
        with db:
            db.execute("DELETE FROM reviews WHERE key=? AND path=? AND kind=? AND note=? "
                       "AND important=? AND export=? AND author=?",
                       (draft.key, draft.path, draft.kind, draft.note, draft.important, draft.export, draft.author))
