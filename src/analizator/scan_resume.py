"""Case-local scan checkpoints. Only completed units become visible as artifacts."""
import hashlib
import json
import os
import sqlite3
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from analizator import __version__, scan_findings
from analizator.contracts.types import Artifact
from analizator.filelock import locked
from analizator.native_core import kernel

_publish_lane = kernel("publish_unique_lane")


def file_stamp(path: Path, status: os.stat_result) -> str:
    """Same stat-based stamp as fingerprint() for a single regular member."""
    return hashlib.sha256(_file_stamp_bytes(path, status)).hexdigest()


def _file_stamp_bytes(path: Path, status: os.stat_result) -> bytes:
    s = status
    return json.dumps([str(path), s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns]).encode()


def fingerprint(path: str) -> str:
    """Identify a read-only input without re-reading its contents, including sparsebundle bands."""
    base = Path(path).resolve()
    digest = hashlib.sha256()

    def include(p: Path) -> None:
        digest.update(_file_stamp_bytes(p, p.stat()))

    include(base)
    if base.is_dir():
        for entry in sorted(base.rglob("*")):
            include(entry)
    return digest.hexdigest()


def sqlite_fingerprint(path: str) -> str | list[str | None]:
    """A read-only SQLite connection may read committed data from WAL, not just the main file."""
    base = Path(path).resolve()
    stamp = fingerprint(str(base))
    sidecars = []
    for suffix in ("-wal", "-journal"):
        try:
            sibling = base.with_name(base.name + suffix)
            # Merely opening a clean WAL-mode database can create an empty WAL.
            # It carries no pages and must not break reuse of the same snapshot.
            sidecars.append(fingerprint(str(sibling)) if sibling.stat().st_size else None)
        except FileNotFoundError:
            sidecars.append(None)
    # Preserve the old job identity for databases with no sidecars.
    return [stamp, *sidecars] if any(sidecars) else stamp


@contextmanager
def checkpoint(case: Any, kind: str, inputs: Any, *, rescan: bool = False) -> Iterator[Checkpoint]:
    raw = json.dumps([1, __version__, kind, inputs], sort_keys=True)
    key = "scan:" + hashlib.sha256(raw.encode()).hexdigest()
    with locked(str(case.dir / (key[5:] + ".lock")), timeout=0):
        job = Checkpoint(case.db._db, key)
        if rescan and job.state:
            # Drop only this scan's cursor and aggregate counts, under the same exclusive lock.
            job.publish()
            job.state = {}
        if job.state:
            at = job.state["done"]
            if kind == "disk":
                from analizator.worker.tasks.scan_index import valid_cursor, valid_file_resume

                mark, file, legacy = (job.state.get(name) for name in ("hash_cursor", "file_cursor", "cursor"))
                if valid_cursor(mark):
                    at = f"hashes, file {mark[0]}"
                elif type(file) is dict and valid_file_resume({key: file.get(key) for key in ("name", "cursor")}):
                    at = f"{file['name']}, file {file['cursor'][0]}"
                elif type(files := job.state.get("file_cursors")) is dict:
                    at = ", ".join(f"{name}, file {item['cursor'][0]}" for name, item in files.items()
                                   if type(item) is dict and item.get("name") == name
                                   and valid_file_resume({key: item.get(key) for key in ("name", "cursor")}))
                elif valid_cursor(legacy):
                    at = f"signatures, entry {legacy[0]}"
            print(f"Resuming {kind} scan at {at}", file=sys.stderr)
        yield job


class Checkpoint:
    """The TEMP table dies with the connection, even on a hard kill. Its contents and
    the next cursor are published in one SQLite transaction. One scan per Case connection.
    """

    def __init__(self, db: sqlite3.Connection, key: str) -> None:
        self.db, self.key = db, key
        db.execute("CREATE TEMP TABLE pending AS SELECT *, 0 AS lane, NULL AS finding_key FROM artifacts WHERE 0")
        db.execute("CREATE INDEX pending_lane ON pending(lane)")
        # Keep the first preview/review key within each lane. Unkeyed rows
        # can represent distinct occurrences and must never be collapsed.
        db.execute("CREATE UNIQUE INDEX pending_identity ON pending(lane,finding_key) WHERE finding_key IS NOT NULL")
        row = db.execute("SELECT value FROM case_meta WHERE key=?", (key,)).fetchone()
        self.state = json.loads(row[0]) if row else {}
        db.execute("CREATE TABLE IF NOT EXISTS scan_tally (job TEXT, kind TEXT, value TEXT, "
                   "n INTEGER, phys TEXT, PRIMARY KEY(job, kind, value))")
        db.execute("CREATE TABLE IF NOT EXISTS scan_known_pending (job TEXT, path TEXT, sha256 TEXT, lists TEXT, "
                   "PRIMARY KEY(job, path)) WITHOUT ROWID")
        self.changes: dict[tuple[str, str], tuple[int, str]] = {}
        self.finding_scope: str | None = None

    def identify_disk_findings(self, scope: str) -> None:
        scan_findings.prepare(self.db, scope)
        self.finding_scope = scope

    def discard_pending(self) -> None:
        """Read the last committed cursor again while still holding this scan's lock."""
        with self.db:
            self.db.execute("DELETE FROM pending")
            row = self.db.execute("SELECT value FROM case_meta WHERE key=?", (self.key,)).fetchone()
            self.state = json.loads(row[0]) if row else {}
        self.changes.clear()

    def stage(self, art: Artifact, *, lane: int = 0) -> None:
        art = art.normalized_time()
        key = (scan_findings.finding_key(art.module, art.kind, art.source_path, art.timestamp_ns, art.data, art.attack)
               if self.finding_scope is not None else None)
        self.db.execute("INSERT INTO pending VALUES(NULL,?,?,?,?,?,?,?,?,?) "
                        "ON CONFLICT(lane,finding_key) WHERE finding_key IS NOT NULL DO NOTHING",
                        (art.module, art.kind, art.source_path, art.timestamp_ns,
                         json.dumps(art.data, sort_keys=True), json.dumps(list(art.attack)),
                         getattr(art, "review_key", None), lane, key))

    def memory_input(self) -> bytes:
        rows = self.db.execute("SELECT kind,value,n,phys FROM scan_tally WHERE job=? ORDER BY rowid", (self.key,))
        return b"".join(json.dumps([k, v, n, int(p)]).encode() + b"\n" for k, v, n, p in rows)

    def totals(self) -> dict[tuple[str, str], tuple[int, str]]:
        rows = self.db.execute("SELECT kind,value,n,phys FROM scan_tally WHERE job=? ORDER BY rowid", (self.key,))
        return {(k, v): (n, p) for k, v, n, p in rows}

    @staticmethod
    def checked_rows(rows: Any) -> Iterator[tuple[tuple[str, str], int, str]]:
        if type(rows) is not list or len(rows) > 128:
            raise ValueError("invalid memory tally")
        for row in rows:
            if type(row) is not list or len(row) != 4:
                raise ValueError("invalid memory tally row")
            k, v, n, p = row
            if (k not in ("email", "url", "endpoint") or type(v) is not str or len(v) > 2048
                    or not v.isascii() or type(n) is not int or not 0 < n < 2**63
                    or type(p) is not int or not 0 <= p < 2**64):
                raise ValueError("invalid memory tally value")
            yield (k, v), n, str(p)

    def update_tally(self, rows: Any) -> None:
        for key, n, phys in self.checked_rows(rows):
            self.changes[key] = n, phys
            if len(self.changes) > 100_000:
                raise ValueError("too many memory tally changes")

    @property
    def finalization_key(self) -> str:
        return "final:" + self.key

    def pending_finalization(self) -> dict[str, Any] | None:
        row = self.db.execute("SELECT value FROM case_meta WHERE key=?", (self.finalization_key,)).fetchone()
        return json.loads(row[0]) if row else None

    def _save_finalization(self, result: dict[str, Any]) -> None:
        self.db.execute("INSERT OR REPLACE INTO case_meta VALUES (?,?)",
                        (self.finalization_key, json.dumps(result)))

    def save_finalization(self, result: dict[str, Any]) -> None:
        with self.db:
            self._save_finalization(result)

    def clear_finalization(self) -> None:
        with self.db:
            self.db.execute("DELETE FROM case_meta WHERE key=?", (self.finalization_key,))

    def has_pending(self, lane: int) -> bool:
        return self.db.execute("SELECT 1 FROM pending WHERE lane=? LIMIT 1", (lane,)).fetchone() is not None

    def _promote(self, lane: int) -> None:
        if _publish_lane is not None:
            if self.finding_scope is not None:
                from analizator.timeline_index import project
                _publish_lane(self.db, lane, self.finding_scope, project)
            else:
                _publish_lane(self.db, lane, None, None)
            return
        last = self.db.execute("SELECT max(id) FROM artifacts").fetchone()[0] or 0
        insert = "INSERT INTO artifacts SELECT id,module,kind,source_path,timestamp_ns,data,attack,review_key "
        if self.finding_scope is None:
            self.db.execute(insert + "FROM pending WHERE lane=? ORDER BY rowid", (lane,))
        else:
            self.db.execute(insert + "FROM pending WHERE lane=? AND (finding_key IS NULL OR NOT EXISTS ("
                            "SELECT 1 FROM scan_finding_keys k WHERE k.scope=? AND k.key=pending.finding_key)) "
                            "ORDER BY rowid", (lane, self.finding_scope))
            from analizator.timeline_index import project
            project(self.db, self.finding_scope, last)
            self.db.execute("INSERT OR IGNORE INTO scan_finding_keys SELECT ?,finding_key "
                            "FROM pending WHERE lane=? AND finding_key IS NOT NULL", (self.finding_scope, lane))
        self.db.execute("DELETE FROM pending WHERE lane=?", (lane,))

    def publish(self, state: dict[str, Any] | None = None, *,
                finalization: dict[str, Any] | None = None, lane: int = 0,
                review_handoff: tuple[str, str, bool] | None = None) -> None:
        with self.db:
            self._promote(lane)
            if review_handoff is not None:
                scope, stamp, skipped = review_handoff
                self.db.execute("INSERT OR REPLACE INTO case_meta VALUES (?,?)",
                                (scope, json.dumps([self.key, stamp, skipped])))
            if finalization is not None:
                self._save_finalization(finalization)
            if state is None:
                self.db.execute("DELETE FROM case_meta WHERE key=?", (self.key,))
                self.db.execute("DELETE FROM scan_tally WHERE job=?", (self.key,))
                self.db.execute("DELETE FROM scan_known_pending WHERE job=?", (self.key,))
            else:
                self.db.execute("INSERT OR REPLACE INTO case_meta VALUES (?,?)", (self.key, json.dumps(state)))
                if self.changes:
                    self.db.executemany("INSERT INTO scan_tally VALUES(?,?,?,?,?) ON CONFLICT(job,kind,value) "
                                        "DO UPDATE SET n=excluded.n",
                                        ((self.key, k, v, n, p) for (k, v), (n, p) in self.changes.items()))
                    if self.db.execute("SELECT count(*) FROM scan_tally WHERE job=?", (self.key,)).fetchone()[0] > 100_000:
                        raise ValueError("too many memory tally entries")
        self.changes.clear()
