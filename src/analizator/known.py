# FILE: src/analizator/known.py
"""Files whose hash a known-good list (NSRL) holds, recorded by `scan --hashdb` per evidence scope.

Views (`ls`, `timeline`, the GUI) can hide them. Only the "good" disposition counts: a file that also
matches a known-bad or informational list is never recorded here, so it is never hidden.
"""
import json
import os
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from analizator.casedb import CaseDB
from analizator.contracts.types import Artifact
from analizator.detect.hashlist import HashDB, match_digests
from analizator.hashing import Digests

if TYPE_CHECKING:
    from analizator.scan_classification import Packet

GOOD_KIND = "known_good_hash"
BATCH = 10_000  # known_files rows per transaction


@dataclass(frozen=True)
class Scope:
    """One filesystem of one evidence item: image path, partition index, APFS volume, snapshot."""
    image: str
    partition: int
    volume: int = 0
    snapshot: str = ""

    @classmethod
    def of(cls, image: str, partition: int, volume: int | None = 0, snapshot: str | None = None) -> Scope:
        return cls(os.path.abspath(image), int(partition), int(volume or 0), snapshot or "")

    def key(self) -> tuple[str, int, int, str]:
        return self.image, self.partition, self.volume, self.snapshot


def read_known(case_dir: str | Path, scope: Scope) -> set[str]:
    """Known-good paths of scope, read-only; empty for a case without them (or an older schema)."""
    db = Path(case_dir) / "case.db"
    if not db.is_file():
        raise ValueError(f"no case database in {case_dir}")
    try:
        con = sqlite3.connect(db.resolve().as_uri() + "?mode=ro", uri=True)
        try:
            rows = con.execute("SELECT path FROM known_files WHERE image = ? AND partition = ? AND volume = ?"
                               " AND snapshot = ?", scope.key()).fetchall()
        finally:
            con.close()
    except sqlite3.OperationalError as exc:
        if "no such table" in str(exc):
            return set()
        raise ValueError(f"cannot read case database: {exc}") from exc
    return {r[0] for r in rows}


_HEX = {"md5": 32, "sha1": 40, "sha256": 64}


def digests_from(art: Artifact) -> Digests | None:
    """Digests from a worker's file_digest artifact; None if malformed (worker data is hostile)."""
    d = art.data
    size = d.get("size")
    if art.kind != "file_digest" or not isinstance(size, int) or type(size) is bool or size < 0:
        return None
    hexes: list[str] = []
    for name, n in _HEX.items():
        v = d.get(name)
        if not isinstance(v, str) or len(v) != n or v.strip("0123456789abcdef"):
            return None
        hexes.append(v)
    return Digests(size, *hexes)


def record_hashes(case_db: CaseDB, scope: Scope, fs: Any, db: HashDB, sink: Callable[[Artifact], None],
                  errors: list[str], on_progress: Callable[[dict[str, Any]], None] | None = None, *,
                  on_known: Callable[[str], None] | None = None, count_first: bool = True) -> int:
    """Hash list matches of every file of fs: bad/info hits go to sink as artifacts, files found ONLY
    on known-good lists go to known_files (replacing scope's earlier rows). Returns how many."""
    case_db.clear_known(scope.key())
    batch: list[tuple[str, str, list[str]]] = []
    total = 0

    def match(art: Artifact) -> None:
        nonlocal total
        d = digests_from(art)
        if d is None:
            errors.append(f"invalid digest record for {art.source_path}")
            return
        hits = list(match_digests(db, art.source_path, art.timestamp_ns, d, include_good=True)) if d.size else []
        if [h.kind for h in hits] == [GOOD_KIND]:
            matches: list[dict[str, str]] = hits[0].data["matches"]  # type: ignore[assignment]
            batch.append((art.source_path, d.sha256, [m["list"] for m in matches]))
            total += 1
            if on_known is not None:
                on_known(art.source_path)
            if len(batch) >= BATCH:
                case_db.add_known(scope.key(), batch)
                batch.clear()
            return
        for hit in hits:
            if hit.kind != GOOD_KIND:
                sink(hit)

    errors += fs.digests(None, match, on_progress=on_progress, count_first=count_first)
    case_db.add_known(scope.key(), batch)
    return total


def hidden_paths(a: Any, part: Any) -> set[str]:
    """CLI --hide-known: the known-good paths a `scan --hashdb` recorded in --case for this scope."""
    if not getattr(a, "hide_known", False):
        return set()
    if not a.case:
        raise ValueError("--hide-known needs --case (a case scanned with --hashdb)")
    shadow = getattr(a, "shadow", None)
    view = f"vss:{shadow}" if shadow is not None else getattr(a, "snapshot", None)
    return read_known(a.case, Scope.of(a.image, part.index, getattr(a, "volume", 0), view))


def record_hashes_resumable(job: Any, scope: Scope, fs: Any, db: HashDB, sink: Callable[[Artifact], None],
                            errors: list[str], on_progress: Callable[[dict[str, Any]], None],
                            save: Callable[[list[Any] | None, int], None], *,
                            on_known: Callable[[str], None] | None = None,
                            on_classification: Callable[[Packet, bool], None] | None = None) -> int:
    """Commit recognized paths, findings and the file cursor in one case transaction.

    This scan's paths are isolated until classification is complete; another scan
    of the same volume must not alter the priority list used when resuming.
    """
    from analizator.worker.tasks.scan_index import valid_cursor

    mark = job.state.get("hash_cursor")
    total = job.state.get("hash_known", 0)
    if type(total) is not int or total < 0 or (mark is not None and not valid_cursor(mark)):
        raise ValueError("invalid digest checkpoint")
    if on_known is not None:
        for path, in job.db.execute("SELECT path FROM scan_known_pending WHERE job=?", (job.key,)):
            on_known(path)
    if job.state.get("hash_done") is True:
        return total

    job.db.execute("CREATE TEMP TABLE pending_known (job TEXT, path TEXT, sha256 TEXT, lists TEXT, "
                   "PRIMARY KEY(job,path)) WITHOUT ROWID")
    batch: list[tuple[str, str, str, str]] = []
    last = mark[0] if mark is not None else 0
    delivered = last

    def flush() -> None:
        job.db.executemany("INSERT OR REPLACE INTO pending_known VALUES (?,?,?,?)", batch)
        batch.clear()

    def persist() -> None:
        flush()
        job.db.execute("INSERT OR REPLACE INTO scan_known_pending SELECT * FROM pending_known")
        job.db.execute("DELETE FROM pending_known")

    def match(art: Artifact) -> None:
        nonlocal total, delivered
        packet = None
        if on_classification is not None:
            from analizator.scan_classification import unpack

            packet = unpack(art, None)
            d = packet.digest
        else:
            d = digests_from(art)
            if d is None:
                raise ValueError("invalid digest record in resumable scan")
        delivered += 1
        # Empty files have a valid digest, but all empty files match that digest.
        # It is not identifying content and must not hide a file or defer it.
        hits = list(match_digests(db, art.source_path, art.timestamp_ns, d, include_good=True)) if d and d.size else []
        recognized = [h.kind for h in hits] == [GOOD_KIND]
        if recognized and d is not None:
            matches = hits[0].data["matches"]
            batch.append((job.key, art.source_path, d.sha256, json.dumps(sorted(m["list"] for m in matches))))
            if len(batch) >= BATCH:
                flush()  # No commit before the corresponding progress message.
            total += 1
            if on_known is not None:
                on_known(art.source_path)
        else:
            for hit in hits:
                if hit.kind != GOOD_KIND:
                    sink(hit)
        if on_classification is not None and packet is not None:
            on_classification(packet, recognized)

    def report(event: dict[str, Any]) -> None:
        nonlocal last
        if event.get("phase") != "hash_cursor":
            on_progress(event)
            return
        cursor = event.get("cursor")
        if not valid_cursor(cursor) or not last < cursor[0] == delivered:
            raise ValueError("invalid digest checkpoint")
        persist()
        save(cursor, total)
        last = cursor[0]

    errors.extend(fs.digests(None, match, on_progress=report, count_first=False,
                             hash_checkpoint=True, hash_cursor=mark,
                             **({"classify": True} if on_classification is not None else {})))
    persist()
    job.db.execute("DELETE FROM known_files WHERE image = ? AND partition = ? AND volume = ? AND snapshot = ?",
                   scope.key())
    job.db.execute("INSERT INTO known_files SELECT ?, ?, ?, ?, path, sha256, lists "
                   "FROM scan_known_pending WHERE job=?", (*scope.key(), job.key))
    save(None, total)
    return total
