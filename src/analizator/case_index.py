"""Rebuildable local indexes. Publish only complete volumes, independently of case.db."""
import hashlib
import json
import os
import sqlite3
import tempfile
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from analizator.contracts.types import FileEntry
from analizator.isolated import IsolatedImage, media_digests
from analizator.private_output import private_file
from analizator.scan_resume import fingerprint

VERSION = 1
PAGE = 500


def digest(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True).encode()).hexdigest()


def stamp(img: Any, path: str) -> str:
    members = img.handler().members if isinstance(img, IsolatedImage) else [path]
    return digest([fingerprint(name) for name in members])


@contextmanager
def connection(path: Path, write: bool = False) -> Iterator[sqlite3.Connection]:
    if path.is_symlink():
        raise ValueError("Unexpected symbolic link for case index")
    if write:
        private_file(path)
    mode = "rw" if write else "ro"
    with closing(sqlite3.connect(path.absolute().as_uri() + "?mode=" + mode, uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.row_factory = sqlite3.Row
        with db:
            yield db


class Results:
    """Case-local derived data. No secrets or unlock parameters in keys."""
    def __init__(self, directory: Path) -> None:
        self.path = directory / "analysis.sqlite"

    def get(self, scope: str, kind: str, key: str = "") -> Any:
        if not self.path.is_file():
            return None
        with connection(self.path) as db:
            row = db.execute("SELECT payload FROM results WHERE scope=? AND kind=? AND key=?",
                             (scope, kind, key)).fetchone()
            return json.loads(row[0]) if row else None

    def put(self, scope: str, kind: str, key: str, value: Any) -> None:
        with connection(self.path, True) as db:
            db.execute("CREATE TABLE IF NOT EXISTS results(scope TEXT,kind TEXT,key TEXT,payload TEXT,"
                       "PRIMARY KEY(scope,kind,key))")
            db.execute("INSERT OR REPLACE INTO results VALUES(?,?,?,?)",
                       (scope, kind, key, json.dumps(value, ensure_ascii=False)))

    def items(self, scope: str, kind: str) -> dict[str, Any]:
        if not self.path.is_file():
            return {}
        with connection(self.path) as db:
            return {r[0]: json.loads(r[1]) for r in db.execute(
                "SELECT key,payload FROM results WHERE scope=? AND kind=?", (scope, kind))}


def entry(row: sqlite3.Row) -> FileEntry:
    return FileEntry(row["path"], int(row["inode"]), row["kind"], row["size"], bool(row["allocated"]),
                     row["mtime_ns"], row["atime_ns"], row["ctime_ns"], row["btime_ns"])


@dataclass(frozen=True)
class Volume:
    directory: Path
    info: dict[str, Any]

    @property
    def key(self) -> str:
        return digest(self.info)

    @property
    def path(self) -> Path:
        return self.directory / f"volume-{self.key}.sqlite"

    @property
    def results(self) -> Results:
        return Results(self.directory)

    @classmethod
    def current(cls, case: Any, session: Any, target: Any) -> Volume | None:
        if not case or not session or not target or session.partition_index is None:
            return None
        path = os.path.abspath(target.image)
        sha = next((e.sha256 for e in reversed(case.evidence()) if os.path.abspath(e.path) == path), "")
        if not sha:
            return None
        return cls.for_source(case.dir, session.img, path, sha, session.partition_index, target.volume,
                              target.snapshot, target.shadow)

    @classmethod
    def for_source(cls, directory: Path, img: Any, image: str, sha: str, partition: int, volume: int,
                   snapshot: str | None, shadow: int | None) -> Volume:
        path = os.path.abspath(image)
        return cls(directory, dict(version=VERSION, image=path, sha256=sha, stamp=stamp(img, path),
                                   partition=partition, volume=volume, snapshot=snapshot, shadow=shadow))

    def check(self, img: Any) -> None:
        if stamp(img, self.info["image"]) != self.info["stamp"]:
            raise ValueError("Evidence changed. Reopen the image before using the index.")

    def ready(self) -> bool:
        if not self.path.is_file():
            return False
        try:
            with connection(self.path) as db:
                row = db.execute("SELECT info FROM manifest").fetchone()
                return bool(row and json.loads(row[0]) == self.info)
        except (sqlite3.Error, ValueError):
            return False

    def build(self, session: Any, cancelled: Callable[[], bool], force: bool = False) -> None:
        self.check(session.img)
        if not force and self.ready():
            return
        if session.partition_index != self.info["partition"]:
            raise ValueError("Partition changed")
        # A previous hash job can attest the exact same set of unchanged source files.
        verified = self.results.get(self.info["sha256"], "verified", self.info["stamp"])
        if cancelled():
            raise InterruptedError
        if force or not verified:
            if media_digests(session.img).sha256 != self.info["sha256"]:
                raise ValueError("SHA-256 mismatch. Index not replaced.")
        if cancelled():
            raise InterruptedError
        with tempfile.TemporaryDirectory(dir=self.directory, prefix=".index-") as work:
            temp = Path(work) / "volume.sqlite"
            with connection(temp, True) as db:
                db.executescript("""
                    CREATE TABLE files(path TEXT, parent TEXT, inode TEXT, kind TEXT, size INTEGER,
                        allocated INTEGER, mtime_ns INTEGER, atime_ns INTEGER, ctime_ns INTEGER,
                        btime_ns INTEGER, ext TEXT, magic TEXT);
                    CREATE TABLE manifest(info TEXT, warnings TEXT, fts INTEGER);
                """)
                try:
                    db.execute("CREATE VIRTUAL TABLE words USING fts5(path, body)")
                    fts = True
                except sqlite3.OperationalError as exc:
                    if "no such module" not in str(exc):
                        raise
                    db.execute("CREATE TABLE words(path TEXT, body TEXT)")
                    fts = False

                def add(e: FileEntry, magic: str, body: str) -> None:
                    if cancelled():
                        raise InterruptedError
                    parent, _, name = e.path.rpartition("/")
                    ext = os.path.splitext(name)[1].lower() if e.kind == "file" else ""
                    db.execute("INSERT INTO files VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                               (e.path, parent or "/", str(e.inode), e.kind, e.size, int(e.allocated),
                                e.mtime_ns, e.atime_ns, e.ctime_ns, e.btime_ns, ext, magic))
                    db.execute("INSERT INTO words VALUES(?,?)", (e.path, body))

                warnings = session.fs.index_files(add)
                if cancelled():
                    raise InterruptedError
                if warnings and self.ready():
                    raise ValueError(f"Index not replaced: {warnings[0]}")
                db.execute("CREATE INDEX parent_idx ON files(parent)")
                db.execute("CREATE INDEX path_idx ON files(path)")
                db.execute("INSERT INTO manifest VALUES(?,?,?)",
                           (json.dumps(self.info), json.dumps(warnings[:100]), int(fts)))
            self.check(session.img)
            if cancelled():
                raise InterruptedError
            os.replace(temp, self.path)
        self.results.put(self.info["sha256"], "verified", self.info["stamp"], True)

    def walk(self, path: str, recursive: bool, sink: Callable[[FileEntry], None]) -> list[str]:
        with connection(self.path) as db:
            if recursive and path != "/":
                raise ValueError("Only root recursion is supported")
            rows = db.execute("SELECT * FROM files") if recursive else db.execute(
                "SELECT * FROM files WHERE parent=?", (path,))
            for row in rows:
                sink(entry(row))
            return json.loads(db.execute("SELECT warnings FROM manifest").fetchone()[0])

    def browse(self, path: str, sink: Callable[[FileEntry], None]) -> dict[str, str]:
        children: list[FileEntry] = []
        self.walk(path, False, children.append)
        kinds = {}
        with connection(self.path) as db:
            for e in children:
                sink(e)
                if e.kind == "dir" and e.allocated:
                    found = {r[0] for r in db.execute(
                        "SELECT DISTINCT kind='dir' FROM files WHERE parent=? AND allocated=1", (e.path,))}
                    kinds[e.path] = ("Mixed" if len(found) == 2 else "Folders" if 1 in found
                                     else "Files" if found else "Empty")
        return kinds

    def names(self, text: str, limit: int) -> list[FileEntry]:
        with connection(self.path) as db:
            db.create_function("fold", 1, str.casefold)
            return [entry(r) for r in db.execute(
                "SELECT * FROM files WHERE kind != 'dir' AND instr(fold(path), ?) LIMIT ?",
                (text.casefold(), limit))]

    def page(self, query: str, offset: int) -> list[dict[str, Any]]:
        with connection(self.path) as db:
            fts = db.execute("SELECT fts FROM manifest").fetchone()[0]
            args: list[Any] = []
            if not query:
                sql = "SELECT *, '' AS fragment FROM files ORDER BY rowid"
            elif fts:
                sql = ("SELECT f.*,snippet(words,1,'[',']','…',18) AS fragment FROM words "
                       "JOIN files f ON f.rowid=words.rowid WHERE words MATCH ?")
                args.append('"' + query.replace('"', '""') + '"')
            else:
                sql = ("SELECT f.*,substr(w.body,1,300) AS fragment FROM words w JOIN files f ON f.rowid=w.rowid "
                       "WHERE instr(lower(w.path),lower(?)) OR instr(lower(w.body),lower(?))")
                args.extend((query, query))
            return [dict(row) for row in db.execute(sql + " LIMIT ? OFFSET ?", (*args, PAGE + 1, offset))]


def saved_volumes(directory: Path) -> list[Volume]:
    volumes = []
    for path in directory.glob("volume-*.sqlite"):
        try:
            with connection(path) as db:
                info = json.loads(db.execute("SELECT info FROM manifest").fetchone()[0])
            if (isinstance(info, dict) and info.get("version") == VERSION
                    and isinstance(info.get("sha256"), str) and isinstance(info.get("image"), str)
                    and {"partition", "volume", "snapshot", "shadow", "stamp"} <= info.keys()):
                volume = Volume(directory, info)
                if volume.path == path:
                    volumes.append(volume)
        except (sqlite3.Error, TypeError, ValueError):
            continue
    return volumes
