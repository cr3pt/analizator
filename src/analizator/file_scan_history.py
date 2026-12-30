"""Case-local file classification and actual dispatch state, independent of findings.

Only the case writer should pass observations from validated scan protocol events.
It owns the database transaction and must persist terminal observations no earlier
than their corresponding checkpoint. This module never treats a run's completion
as evidence that each previously assigned file was checked.
"""
import hashlib
import json
import re
import sqlite3
import struct
import time
from array import array
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from analizator.contracts.types import FileEntry

DIGEST_CACHE_DETECTORS = frozenset({"clamav", "launchd"})

State = Literal["assigned", "checked", "skipped", "failed"]
RunStatus = Literal["running", "complete", "partial", "cancelled", "failed"]
_TOKEN = re.compile(r"[a-z][a-z0-9_-]{0,63}", re.ASCII)
_HASH = re.compile(r"[0-9a-f]{64}", re.ASCII)
_STATES = frozenset({"assigned", "checked", "skipped", "failed"})
_RUN_STATES = frozenset({"running", "complete", "partial", "cancelled", "failed"})
_ORIGIN = frozenset({"partition", "volume", "snapshot", "shadow", "evidence_id", "path_key"})
_BATCH = 256
_MAX_PATH = 4096
_MAX_DETECTORS = 128
_MAX_PAGE = 1000
_CLASSIFICATION_POLICY = 2
_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS file_history_runs (
        run_id TEXT PRIMARY KEY, source_id TEXT NOT NULL, job_key TEXT NOT NULL,
        detectors TEXT NOT NULL, origin TEXT NOT NULL, started_ns INTEGER NOT NULL,
        status TEXT NOT NULL, finished_ns INTEGER
    ) WITHOUT ROWID""",
    "CREATE INDEX IF NOT EXISTS file_history_run_scope ON file_history_runs(source_id, started_ns)",
    """CREATE TABLE IF NOT EXISTS file_history_classifications (
        run_id TEXT PRIMARY KEY REFERENCES file_history_runs(run_id), policy INTEGER NOT NULL
    ) WITHOUT ROWID""",
    """CREATE TABLE IF NOT EXISTS file_history_files (
        file_id INTEGER PRIMARY KEY, run_id TEXT NOT NULL REFERENCES file_history_runs(run_id),
        identity BLOB NOT NULL, path BLOB NOT NULL, inode BLOB NOT NULL,
        size INTEGER NOT NULL, allocated INTEGER NOT NULL, mtime_ns INTEGER,
        file_type TEXT, UNIQUE(run_id, identity)
    )""",
    "CREATE INDEX IF NOT EXISTS file_history_by_path ON file_history_files(path, file_id DESC)",
    """CREATE TABLE IF NOT EXISTS file_history_hashes (
        run_id TEXT NOT NULL, identity BLOB NOT NULL, sha256 TEXT NOT NULL,
        PRIMARY KEY(run_id, identity),
        FOREIGN KEY(run_id, identity) REFERENCES file_history_files(run_id, identity)
    ) WITHOUT ROWID""",
    """CREATE TABLE IF NOT EXISTS file_history_routes (
        run_id TEXT NOT NULL, identity BLOB NOT NULL, detector TEXT NOT NULL,
        state TEXT NOT NULL, reason TEXT, assigned_ns INTEGER, last_ns INTEGER NOT NULL,
        PRIMARY KEY(run_id, identity, detector),
        FOREIGN KEY(run_id, identity) REFERENCES file_history_files(run_id, identity)
    ) WITHOUT ROWID""",
)
_UPSERT_FILE = """INSERT INTO file_history_files(run_id,identity,path,inode,size,allocated,mtime_ns,file_type)
    VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(run_id,identity) DO UPDATE SET file_type=excluded.file_type
    WHERE excluded.file_type IS NOT NULL AND file_history_files.file_type IS NULL"""
_UPSERT_ROUTE = """INSERT INTO file_history_routes(run_id,identity,detector,state,reason,assigned_ns,last_ns)
    VALUES (?,?,?,?,?,?,?) ON CONFLICT(run_id,identity,detector) DO UPDATE SET
    state=excluded.state, reason=excluded.reason,
    assigned_ns=coalesce(file_history_routes.assigned_ns, excluded.assigned_ns),
    last_ns=excluded.last_ns
    WHERE file_history_routes.state='assigned'
       OR excluded.state IN ('checked','skipped','failed')"""


@dataclass(frozen=True, slots=True)
class Record:
    entry: FileEntry
    file_type: str | None = None
    detector: str | None = None
    state: State | None = None
    reason: str | None = None
    sha256: str | None = None


def _token(value: object) -> bool:
    return type(value) is str and _TOKEN.fullmatch(value) is not None


def _path(path: str) -> bytes:
    if type(path) is not str or not (1 < len(path) <= _MAX_PATH) or not path.startswith("/") or "\0" in path:
        raise ValueError("invalid file history path")
    # Windows and disk-image names can contain lone UTF-16 surrogates.
    return path.encode("utf-8", "surrogatepass")


def _run_id(run_id: str) -> None:
    if type(run_id) is not str or not (1 <= len(run_id) <= 64) or not run_id.isascii() or not all(
        c.isalnum() or c in "_-" for c in run_id
    ):
        raise ValueError("invalid file history run")


def _scope(source_id: str) -> None:
    if type(source_id) is not str or not _HASH.fullmatch(source_id):
        raise ValueError("invalid file history source")


def _origin(origin: dict[str, Any]) -> str:
    if type(origin) is not dict or set(origin) - _ORIGIN:
        raise ValueError("invalid file history origin")
    for key, value in origin.items():
        if value is None:
            continue
        if key == "path_key":
            _scope(value)
        elif key == "snapshot":
            if type(value) is not str or not value or len(value) > 512 or "\0" in value:
                raise ValueError("invalid file history snapshot")
        elif type(value) is not int or not 0 <= value < 1 << 63:
            raise ValueError("invalid file history origin ID")
    return json.dumps(origin, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def begin(db: sqlite3.Connection, *, run_id: str, source_id: str, job_key: str,
          detectors: Iterable[str], origin: dict[str, Any]) -> None:
    """Register a new attempt; the caller owns the transaction."""
    _run_id(run_id)
    _scope(source_id)
    if type(job_key) is not str or not 1 <= len(job_key) <= 128 or "\0" in job_key:
        raise ValueError("invalid file history job key")
    selected = []
    for detector in detectors:
        if len(selected) >= _MAX_DETECTORS or not _token(detector) or detector in selected:
            raise ValueError("invalid file history detector selection")
        selected.append(detector)
    origin_json = _origin(origin)
    # Do not use executescript(): it commits unrelated case/checkpoint writes.
    for sql in _SCHEMA:
        db.execute(sql)
    from analizator.timeline_index import prepare
    prepare(db, source_id, origin_json)
    db.execute("INSERT INTO file_history_runs VALUES (?,?,?,?,?,?,'running',NULL)",
               (run_id, source_id, job_key, json.dumps(selected), origin_json, time.time_ns()))


def finish(db: sqlite3.Connection, run_id: str, status: RunStatus) -> None:
    _run_id(run_id)
    if status not in _RUN_STATES or status == "running":
        raise ValueError("invalid terminal history run state")
    result = db.execute("UPDATE file_history_runs SET status=?, finished_ns=? WHERE run_id=? AND status='running'",
                        (status, time.time_ns(), run_id))
    if result.rowcount != 1:
        raise ValueError("file history run is not active")


def _identity(entry: FileEntry) -> tuple[bytes, bytes, bytes]:
    path = _path(entry.path)
    if (entry.kind != "file" or type(entry.allocated) is not bool
            or type(entry.size) is not int or not 0 <= entry.size < 1 << 63
            or type(entry.inode) is not int or not 0 <= entry.inode < 1 << 64
            or (entry.mtime_ns is not None and
                (type(entry.mtime_ns) is not int or not -(1 << 63) <= entry.mtime_ns < 1 << 63))):
        raise ValueError("invalid file history metadata")
    inode = struct.pack(">Q", entry.inode)
    stamp = b"" if entry.mtime_ns is None else struct.pack(">q", entry.mtime_ns)
    key = hashlib.sha256(inode + struct.pack(">Q??", entry.size, entry.allocated, bool(stamp)) + stamp + path).digest()
    return key, path, inode


def content_identity(entry: FileEntry) -> str:
    """Get the compact metadata identity used for the stored content digest."""
    return _identity(entry)[0].hex()


def cached_sha256(db: sqlite3.Connection, run_id: str, source_id: str, job_key: str, identity: str) -> str | None:
    if type(identity) is not str or _HASH.fullmatch(identity) is None:
        return None
    row = db.execute("""SELECT h.sha256 FROM file_history_hashes h
        JOIN file_history_runs r USING(run_id)
        WHERE h.run_id=? AND r.source_id=? AND r.job_key=? AND h.identity=?""",
        (run_id, source_id, job_key, bytes.fromhex(identity))).fetchone()
    return row[0] if row and type(row[0]) is str and _HASH.fullmatch(row[0]) else None


def invalid_checked_digests(db: sqlite3.Connection, run_id: str, source_id: str, job_key: str,
                            *, limit: int = 33) -> list[tuple[str, int, str]]:
    """Inspect persisted metadata only; skips and read failures are not database inconsistencies."""
    rows = db.execute("""SELECT f.path, f.inode, CASE WHEN h.identity IS NULL THEN 'missing' ELSE 'invalid' END
        FROM file_history_routes route JOIN file_history_runs r USING(run_id)
        JOIN file_history_files f USING(run_id, identity)
        LEFT JOIN file_history_hashes h USING(run_id, identity)
        WHERE route.run_id=? AND r.source_id=? AND r.job_key=? AND route.detector='hashes'
          AND route.state='checked' AND (h.identity IS NULL OR typeof(h.sha256)!='text'
              OR length(CAST(h.sha256 AS BLOB))!=64 OR instr(h.sha256, char(0))!=0
              OR h.sha256 GLOB '*[^0-9a-f]*')
        LIMIT ?""", (run_id, source_id, job_key, limit))
    return [(path.decode("utf-8", "surrogatepass"), int.from_bytes(inode, "big"), reason)
            for path, inode, reason in rows]


@dataclass(frozen=True)
class DigestCache:
    """Trusted, read-only view of the committed hashes from one exact scan checkpoint."""
    database: Path
    run_id: str
    source_id: str
    job_key: str

    @contextmanager
    def open(self) -> Iterator[Callable[[str], str | None]]:
        db: sqlite3.Connection | None = None
        unavailable = False

        def lookup(identity: str) -> str | None:
            nonlocal db, unavailable
            if unavailable:
                return None
            try:
                if db is None:
                    db = sqlite3.connect(self.database.absolute().as_uri() + "?mode=ro", uri=True, timeout=0.1,
                                         autocommit=True)
                    db.execute("PRAGMA trusted_schema = OFF")
                    db.execute("PRAGMA query_only = ON")
                return cached_sha256(db, self.run_id, self.source_id, self.job_key, identity)
            except sqlite3.Error as exc:
                # A temporary writer lock may clear before the next request.
                unavailable = (getattr(exc, "sqlite_errorcode", 0) & 0xFF) not in (
                    sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)
                return None

        try:
            yield lookup
        finally:
            if db is not None:
                db.close()


def write(db: sqlite3.Connection, run_id: str, records: Iterable[Record]) -> None:
    """Batch metadata only; classification can be unknown even when a route exists."""
    _run_id(run_id)
    from analizator.timeline_index import index_files, sid
    lookup = db.execute("SELECT status,detectors,source_id FROM file_history_runs WHERE run_id=?", (run_id,)).fetchone()
    if lookup is None or lookup[0] != "running":
        raise ValueError("file history run is not active")
    selected = frozenset(json.loads(lookup[1]))
    scope = sid(db, lookup[2])
    batch: dict[bytes, FileEntry] = {}
    files: list[tuple[Any, ...]] = []
    routes: list[tuple[Any, ...]] = []
    digests: list[tuple[str, bytes, str]] = []
    now = time.time_ns()

    def flush() -> None:
        db.executemany(_UPSERT_FILE, files)
        index_files(db, scope, batch)
        batch.clear()
        if routes:
            db.executemany(_UPSERT_ROUTE, routes)
        if digests:
            db.executemany("INSERT OR IGNORE INTO file_history_hashes VALUES (?,?,?)", digests)
        files.clear()
        routes.clear()
        digests.clear()

    for record in records:
        # 7z is a canonical file signature, not a detector or reason token.
        if not isinstance(record, Record) or (
            record.file_type is not None and not (_token(record.file_type) or record.file_type == "7z")
        ):
            raise ValueError("invalid file history classification")
        entry = record.entry
        key, path, inode = _identity(entry)
        if record.detector is None or record.detector in ("hashes", "signatures") or any(
                v is not None for v in (entry.atime_ns, entry.ctime_ns, entry.btime_ns)):
            batch[key] = entry
        files.append((run_id, key, path, inode, entry.size, entry.allocated, entry.mtime_ns, record.file_type))
        if record.sha256 is not None:
            _scope(record.sha256)
            if record.detector != "hashes" or record.state != "checked" or not entry.allocated:
                raise ValueError("invalid file history digest coverage")
            digests.append((run_id, key, record.sha256))
        if record.detector is not None:
            if (not _token(record.detector) or record.detector not in selected or record.state not in _STATES
                    or (record.reason is not None and not _token(record.reason))):
                raise ValueError("invalid file history route")
            routes.append((run_id, key, record.detector, record.state, record.reason,
                           now if record.state == "assigned" else None, now))
        elif record.state is not None or record.reason is not None:
            raise ValueError("state and reason require a file history detector")
        if len(files) >= _BATCH:
            flush()
    if files:
        flush()


def file_history(db: sqlite3.Connection, *, source_id: str, path: str,
                 limit: int = 100, before: int | None = None) -> list[dict[str, Any]]:
    """Page newest file observations first; use last file_id as the next before."""
    _scope(source_id)
    path_blob = _path(path)
    if (type(limit) is not int or not 1 <= limit <= _MAX_PAGE
            or (before is not None and (type(before) is not int or not 0 < before <= (1 << 63) - 1))):
        raise ValueError("invalid file history page")
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='file_history_runs'").fetchone() is None:
        return []  # Case predates the feature; absence is not evidence that the file was omitted.
    has_digests = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='file_history_hashes'").fetchone()
    page = db.execute("""SELECT f.file_id,f.run_id,f.identity,f.inode,f.size,f.allocated,f.mtime_ns,
          f.file_type,r.job_key,r.detectors,r.origin,r.started_ns,r.status,r.finished_ns
        FROM file_history_files f JOIN file_history_runs r USING(run_id)
        WHERE r.source_id=? AND f.path=? AND f.file_id<?
        ORDER BY f.file_id DESC LIMIT ?""",
                      (source_id, path_blob, before if before is not None else (1 << 63) - 1, limit))
    result = []
    for file_id, run_id, key, inode, size, allocated, stamp, kind, job, detectors, origin, started, status, finished in page:
        routes = [{"detector": detector, "state": state, "reason": reason, "assigned_ns": assigned, "last_ns": last}
                  for detector, state, reason, assigned, last in db.execute(
                      """SELECT detector,state,reason,assigned_ns,last_ns FROM file_history_routes
                         WHERE run_id=? AND identity=? ORDER BY detector""", (run_id, key))]
        sha = db.execute("SELECT sha256 FROM file_history_hashes WHERE run_id=? AND identity=?",
                         (run_id, key)).fetchone() if has_digests else None
        result.append({"file_id": file_id, "run_id": run_id, "sha256": sha[0] if sha and type(sha[0]) is str and _HASH.fullmatch(sha[0]) else None, "source_id": source_id, "path": path,
                       "inode": int.from_bytes(inode, "big"), "size": size, "allocated": bool(allocated),
                       "mtime_ns": stamp, "file_type": kind, "job_key": job, "detectors": json.loads(detectors),
                       "origin": json.loads(origin), "started_ns": started, "status": status, "finished_ns": finished,
                       "routes": routes})
    return result


def carry_classification(db: sqlite3.Connection, previous: str, current: str) -> None:
    """Carry forward only the atomically published prefix of this same evidence/job."""
    _run_id(previous)
    _run_id(current)
    if previous == current or db.execute("""SELECT 1 FROM file_history_runs a, file_history_runs b
        WHERE a.run_id=? AND b.run_id=? AND a.source_id=b.source_id AND a.job_key=b.job_key AND b.status='running'""",
        (previous, current)).fetchone() is None:
        raise ValueError("classification checkpoint belongs to a different scan")
    db.execute("""INSERT INTO file_history_files(run_id, identity, path, inode, size, allocated, mtime_ns, file_type)
        SELECT ?, identity, path, inode, size, allocated, mtime_ns, file_type FROM file_history_files WHERE run_id=?""",
        (current, previous))
    db.execute("""INSERT INTO file_history_routes(run_id, identity, detector, state, reason, assigned_ns, last_ns)
        SELECT ?, identity, detector, state, reason, assigned_ns, last_ns FROM file_history_routes WHERE run_id=?""",
        (current, previous))
    db.execute("""INSERT INTO file_history_hashes SELECT ?, identity, sha256 FROM file_history_hashes WHERE run_id=?""",
               (current, previous))


def freeze_classification(db: sqlite3.Connection, run_id: str) -> None:
    _run_id(run_id)
    db.execute("INSERT OR REPLACE INTO file_history_classifications VALUES (?,?)", (run_id, _CLASSIFICATION_POLICY))


def latest_classification(db: sqlite3.Connection, source_id: str) -> str | None:
    _scope(source_id)
    row = db.execute("""SELECT r.run_id FROM file_history_classifications c
        JOIN file_history_runs r USING(run_id) WHERE r.source_id=? AND c.policy=?
        ORDER BY r.started_ns DESC LIMIT 1""", (source_id, _CLASSIFICATION_POLICY)).fetchone()
    return row[0] if row is not None else None


@dataclass(frozen=True)
class _Replay:
    database: Path
    run_id: str
    ids: array[int]

    def __iter__(self) -> Iterator[FileEntry]:
        # Release the SQLite read lock before yielding. The writer must be able
        # to publish checkpoints even while a parser is waiting for input.
        db = sqlite3.connect(self.database.as_uri() + "?mode=ro", uri=True, autocommit=True)
        try:
            db.execute("PRAGMA trusted_schema = OFF")
            db.execute("PRAGMA query_only = ON")
            for offset in range(0, len(self.ids), 512):
                page = self.ids[offset:offset + 512]
                placeholders = ",".join("?" for _ in page)
                rows = db.execute(
                    "SELECT file_id,path,inode,size,allocated,mtime_ns FROM file_history_files "
                    f"WHERE run_id=? AND file_id IN ({placeholders})", (self.run_id, *page))
                entries = {i: _entry(*values) for i, *values in rows}
                if len(entries) != len(page):
                    raise ValueError("incomplete saved file queue")
                for i in page:
                    yield entries[i]
        finally:
            db.close()


def routed_files(db: sqlite3.Connection, run_id: str, *, source_id: str, job_key: str | None = None,
                 limit: int = 32768, server_stages: tuple[str, ...] = ()) -> dict[str, Iterable[FileEntry]]:
    """Load queues from one completed header pass, under one audited scan checkpoint."""
    _run_id(run_id)
    _scope(source_id)
    if db.execute("""SELECT 1 FROM file_history_runs r
                     LEFT JOIN file_history_classifications c USING(run_id)
                     WHERE r.run_id=? AND r.source_id=? AND (r.job_key=? OR c.policy IN (1,?))""",
                  (run_id, source_id, job_key, _CLASSIFICATION_POLICY)).fetchone() is None:
        raise ValueError("the saved header classification belongs to another scan")
    stages = ("evtx", "minidump", "browsers", *server_stages)
    queues: dict[str, list[FileEntry]] = {name: [] for name in stages}
    ids = {name: array("q") for name in stages}
    database = db.execute("PRAGMA database_list").fetchone()[2]
    for name, file_id, entry in _targets(db, run_id, server_stages):
        ids[name].append(file_id)
        if not database or len(ids[name]) <= limit:
            queues[name].append(entry)
        elif len(ids[name]) == limit + 1:
            queues[name].clear()
    return {name: _Replay(Path(database), run_id, ids[name]) if database and len(ids[name]) > limit
            else tuple(queues[name]) for name in stages}


def _entry(path: bytes, inode: bytes, size: int, allocated: int, stamp: int | None) -> FileEntry:
    return FileEntry(path.decode("utf-8", "surrogatepass"), int.from_bytes(inode, "big"),
                     "file", size, bool(allocated), stamp)


def _targets(db: sqlite3.Connection, run_id: str,
             server_stages: tuple[str, ...]) -> Iterator[tuple[str, int, FileEntry]]:
    from analizator.plugins.standard.browsers import classified_candidate, standard_candidate
    from analizator.plugins.standard.mysql import is_mysql_file
    from analizator.server_coverage import TEXT_SERVER_STAGES
    from analizator.worker.tasks.scan_index import candidate

    if not set(server_stages) <= {"mysql", *TEXT_SERVER_STAGES}:
        raise ValueError("invalid server routing stage")
    server = {n: (is_mysql_file if n == "mysql" else candidate(n)) for n in server_stages}

    rows = db.execute(
        """SELECT file_id,path,inode,size,allocated,mtime_ns,file_type FROM file_history_files
            WHERE run_id=?
            AND (? OR file_type IN ('evtx','minidump','unallocated_evtx','sqlite','bplist','unavailable')
                OR instr(lower(cast(path AS TEXT)), 'webcachev') > 0
                OR instr(lower(cast(path AS TEXT)), 'history.plist') > 0
                OR instr(lower(cast(path AS TEXT)), 'downloads.plist') > 0)
            ORDER BY path,inode,size,allocated,mtime_ns""", (run_id, bool(server)),
    )
    for file_id, path, inode, size, allocated, stamp, kind in rows:
        stage = "evtx" if kind == "unallocated_evtx" else kind
        entry = _entry(path, inode, size, allocated, stamp)
        if stage in ("evtx", "minidump"):
            if size >= (4096 if stage == "evtx" else 32):
                yield stage, file_id, entry
        elif kind == "unavailable":
            # A failed first read is not a negative classification. Keep these
            # entries eligible for the parsers which could inspect them again.
            for fallback in ("evtx", "minidump", "browsers"):
                eligible = standard_candidate if fallback == "browsers" else candidate(fallback)
                if eligible(entry):
                    yield fallback, file_id, entry
        elif classified_candidate(entry, kind or ""):
            yield "browsers", file_id, entry
        for name, usable in server.items():
            detected_binlog = name == "mysql" and kind == "mysql-binlog"
            if detected_binlog or usable(entry):
                yield name, file_id, entry


def sources(db: sqlite3.Connection, path: str, *, origin: dict[str, Any] | None = None,
            limit: int = 20) -> list[str]:
    path_blob = _path(path)
    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("invalid file history source limit")
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='file_history_runs'").fetchone() is None:
        return []
    where = ""
    params: list[Any] = [path_blob]
    if origin is not None:
        _origin(origin)
        for key in ("path_key", "partition", "volume", "snapshot", "shadow"):
            if key in origin:
                where += " AND json_extract(r.origin, ?) IS ?"
                params.extend((f"$.{key}", origin[key]))
    params.append(limit)
    return [row[0] for row in db.execute(
        """SELECT r.source_id FROM file_history_files f JOIN file_history_runs r USING(run_id)
           WHERE f.path=?""" + where + " GROUP BY r.source_id ORDER BY max(f.file_id) DESC LIMIT ?", params)]
