# FILE: src/analizator/known.py
"""Files whose hash a known-good list (NSRL) holds, recorded by `scan --hashdb` per evidence scope.

Views (`ls`, `timeline`, the GUI) can hide them. Only the "good" disposition counts: a file that also
matches a known-bad or informational list is never recorded here, so it is never hidden.
"""
import os
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from analizator.casedb import CaseDB
from analizator.contracts.types import Artifact
from analizator.detect.hashlist import MAX_SIZE, HashDB, match_digests
from analizator.hashing import Digests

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
        hits = list(match_digests(db, art.source_path, art.timestamp_ns, d, include_good=True))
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

    errors += fs.digests(MAX_SIZE, match, on_progress=on_progress, count_first=count_first)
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
