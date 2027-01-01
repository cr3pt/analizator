"""Known-good / known-bad hash lists in a local SQLite index (NSRL, IOC). Offline, read-only inputs."""
import csv
import re
import sqlite3
import time
from collections.abc import Callable, Iterable, Iterator
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from analizator.contracts.types import Artifact, FileEntry
from analizator.hashing import Digests, hash_chunks
from analizator.native_core import kernel
from analizator.scan_activity import Activity, span

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

_file_blocks = kernel("FileBlocks")
_reference_hits = kernel("reference_hits")
_group_hits = kernel("group_hits")
_reference_keys = kernel("reference_keys")

DISPOSITIONS = ("good", "bad", "info")
_ALGO_BY_LEN = {32: "md5", 40: "sha1", 64: "sha256"}
_ALGOS = frozenset(_ALGO_BY_LEN.values())
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_CSV_HEADERS = {"sha-1", "sha1", "md5", "sha-256", "sha256"}
BATCH = 50_000
PROGRESS_ROWS = 1_000_000  # NSRL import: report every N source rows
MAX_SIZE = 256 * 1024 * 1024
CHUNK = 1 << 20
Row = tuple[bytes | None, str | None]

_SCHEMA = """
CREATE TABLE IF NOT EXISTS lists (
    name TEXT PRIMARY KEY, disposition TEXT NOT NULL CHECK (disposition IN ('good','bad','info')),
    source TEXT NOT NULL, imported_ns INTEGER NOT NULL, count INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS entries (
    hash BLOB NOT NULL, list TEXT NOT NULL REFERENCES lists(name), label TEXT,
    PRIMARY KEY (hash, list)) WITHOUT ROWID;
"""


# Fixed three indexed probes in one statement. The ordinal preserves the
# previous algorithm order, even when a caller supplies duplicate digests.
_LOOKUP_DIGESTS = """
WITH requested(ord, hash) AS (VALUES (0, ?), (1, ?), (2, ?))
SELECT r.hash, e.list, l.disposition, e.label
FROM requested r
CROSS JOIN entries e ON e.hash = r.hash
CROSS JOIN lists l ON l.name = e.list
ORDER BY r.ord, e.list
"""


@dataclass(frozen=True, slots=True)
class Match:
    list: str
    disposition: str
    algo: str
    label: str | None


@dataclass(frozen=True, slots=True)
class ImportStats:
    added: int
    invalid: int


def normalize(value: str) -> bytes | None:
    s = value.strip().strip('"')
    if len(s) in _ALGO_BY_LEN and _HEX.match(s):
        return bytes.fromhex(s)
    return None


class HashDB:
    def __init__(self, path: str, *, readonly: bool = False) -> None:
        if readonly:
            # One snapshot across all lookups. Never initialize a selected file.
            self._db = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True)
            try:
                self._db.execute("PRAGMA trusted_schema = OFF")
                self._db.execute("BEGIN")
                self._db.execute("SELECT e.hash, e.label, l.disposition FROM entries e "
                                 "JOIN lists l ON e.list = l.name LIMIT 0")
            except sqlite3.Error:
                self.close()
                raise
            return
        self._db = sqlite3.connect(path)
        self._db.executescript(_SCHEMA)
        self._db.execute("PRAGMA foreign_keys = ON")

    def close(self) -> None:
        self._db.close()

    def lists(self) -> dict[str, tuple[str, int]]:
        rows = self._db.execute("SELECT name, disposition, count FROM lists")
        return {n: (d, c) for n, d, c in rows}

    def _ensure_list(self, name: str, disposition: str, source: str) -> None:
        if disposition not in DISPOSITIONS:
            raise ValueError(f"disposition must be one of {DISPOSITIONS}")
        row = self._db.execute("SELECT disposition FROM lists WHERE name = ?", (name,)).fetchone()
        if row and row[0] != disposition:
            raise ValueError(f"list {name!r} already exists as {row[0]!r}")
        with self._db:
            self._db.execute(
                "INSERT OR IGNORE INTO lists (name, disposition, source, imported_ns)"
                " VALUES (?,?,?,?)",
                (name, disposition, source, time.time_ns()),
            )

    def _insert(self, name: str, rows: Iterable[Row]) -> ImportStats:
        added = invalid = 0
        batch: list[tuple[bytes, str, str | None]] = []
        for h, label in rows:
            if h is None:
                invalid += 1
                continue
            batch.append((h, name, label))
            if len(batch) >= BATCH:
                added += self._flush(name, batch)
        added += self._flush(name, batch)
        return ImportStats(added, invalid)

    def _flush(self, name: str, batch: list[tuple[bytes, str, str | None]]) -> int:
        if not batch:
            return 0
        with self._db:
            before = self._db.total_changes
            self._db.executemany("INSERT OR IGNORE INTO entries VALUES (?,?,?)", batch)
            n = self._db.total_changes - before
            self._db.execute("UPDATE lists SET count = count + ? WHERE name = ?", (n, name))
        batch.clear()
        return n

    def import_lines(
        self, name: str, disposition: str, lines: Iterable[str], source: str = ""
    ) -> ImportStats:
        """One hash per line, optional label after whitespace/comma/semicolon, '#' comments."""
        self._ensure_list(name, disposition, source)

        def rows() -> Iterator[Row]:
            for line in lines:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = re.split(r"[\s,;]+", line, maxsplit=1)
                label = parts[1].lstrip("*").strip() if len(parts) > 1 else ""
                yield normalize(parts[0]), label or None

        return self._insert(name, rows())

    def import_csv(
        self, name: str, disposition: str, lines: Iterable[str], source: str = ""
    ) -> ImportStats:
        """Legacy NSRL RDS 2.x NSRLFile.txt CSV with header row (SHA-1, MD5, FileName, ...)."""
        self._ensure_list(name, disposition, source)
        reader = csv.reader(lines)
        header = [c.strip().lower() for c in next(reader, [])]
        cols = [i for i, c in enumerate(header) if c in _CSV_HEADERS]
        label_col = header.index("filename") if "filename" in header else None

        def rows() -> Iterator[Row]:
            for r in reader:
                label = r[label_col] if label_col is not None and label_col < len(r) else None
                for i in cols:
                    if i < len(r) and r[i].strip():
                        yield normalize(r[i]), label

        return self._insert(name, rows())

    def import_nsrl_sqlite(
        self, name: str, db_path: str, algos: tuple[str, ...] = ("sha256", "sha1", "md5"),
        disposition: str = "good", progress: Callable[[int], None] | None = None,
    ) -> ImportStats:
        """NSRL RDSv3 SQLite, opened read-only and immutable (the input is never modified).

Columns are selected BY NAME (TP-4): the DISTINCT_HASH view of a real NSRL dump
may reorder its columns, and a positional SELECT * silently imported wrong
columns as hashes. algos are already validated against _ALGOS, so joining
them into the query is inert.
        """
        bad = [a for a in algos if a not in _ALGOS]
        if not algos or bad:
            raise ValueError(f"unsupported algorithms {bad or 'none'}: use md5, sha1, sha256")
        self._ensure_list(name, disposition, f"nsrl-rdsv3:{Path(db_path).name}")
        src = sqlite3.connect(Path(db_path).resolve().as_uri() + "?mode=ro&immutable=1", uri=True)
        try:
            src.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, True)  # a downloaded file: no trusted schema
            src.setconfig(sqlite3.SQLITE_DBCONFIG_TRUSTED_SCHEMA, False)
            names = {r[0] for r in src.execute("SELECT name FROM sqlite_master")}
            table = "DISTINCT_HASH" if "DISTINCT_HASH" in names else "FILE"
            query = f"SELECT {', '.join(algos)} FROM {table}"

            def rows() -> Iterator[Row]:
                for i, r in enumerate(src.execute(query), 1):
                    if progress and i % PROGRESS_ROWS == 0:
                        progress(i)
                    for v in r:
                        yield (normalize(v) if v else None), None

            return self._insert(name, rows())
        finally:
            src.close()

    def lookup(self, hex_digest: str) -> list[Match]:
        return list(self.iter_lookup(hex_digest))

    def iter_lookup(self, hex_digest: str) -> Iterator[Match]:
        h = normalize(hex_digest)
        if h is None:
            return
        q = (
            "SELECT e.list, l.disposition, e.label FROM entries e"
            " JOIN lists l ON l.name = e.list WHERE e.hash = ? ORDER BY e.list"
        )
        algo = _ALGO_BY_LEN[len(h) * 2]
        for n, d, lb in self._db.execute(q, (h,)):
            yield Match(n, d, algo, lb)

    def lookup_digests(self, d: Digests) -> list[Match]:
        hashes = _reference_keys(d.sha256, d.sha1, d.md5) if _reference_keys else None
        if hashes is not None and _reference_hits:
            return _reference_hits(self._db, _LOOKUP_DIGESTS, hashes, Match)
        if hashes is None:
            hashes = tuple(normalize(h) for h in (d.sha256, d.sha1, d.md5))
        if not any(hashes):
            return []
        return [Match(n, disposition, _ALGO_BY_LEN[len(h) * 2], label)
                for h, n, disposition, label in self._db.execute(_LOOKUP_DIGESTS, hashes)]


_RANK = {"bad": 0, "info": 1, "good": 2}


def compare_streams(path: str, digests: dict[int, Digests],
                    check: Callable[[], None] | None = None) -> dict[int, list[Match]]:
    """Compare already computed hashes without reopening the evidence."""
    hits: dict[int, list[Match]] = {}
    remaining = 100_000
    text_budget = 16 << 20
    with closing(HashDB(path, readonly=True)) as db:
        for key, digest in digests.items():
            if check:
                check()
            matches: list[Match] = []
            for value in (digest.sha256, digest.sha1, digest.md5):
                for match in db.iter_lookup(value):
                    if check:
                        check()
                    if (
                        match.disposition not in _RANK
                        or not isinstance(match.list, str)
                        or (match.label is not None and not isinstance(match.label, str))
                    ):
                        raise ValueError("Invalid hash database")
                    remaining -= 1
                    text_budget -= len(match.list) + len(match.label or "")
                    if remaining < 0 or text_budget < 0:
                        raise ValueError("Too many hash matches")
                    matches.append(match)
            if matches:
                hits[key] = sorted(matches, key=lambda m: _RANK[m.disposition])
    return dict(sorted(hits.items(), key=lambda pair: _RANK[pair[1][0].disposition]))


def file_chunks(fs: FileSystem, e: FileEntry) -> Iterator[bytes]:
    if _file_blocks and e.size >= 0:
        yield from _file_blocks(fs, e.path, e.size, CHUNK)
        return
    if e.size == 0:
        return
    sequential = getattr(fs, "stream_chunks", None)
    if sequential is not None:
        offset = 0
        for data in sequential(e.path, e.size, CHUNK):
            if not data or len(data) > min(CHUNK, e.size - offset):
                raise OSError(f"invalid stream length at {offset}, expected {e.size} bytes")
            offset += len(data)
            yield data
        if offset != e.size:
            raise OSError(f"short read at {offset}, expected {e.size} bytes")
        return
    offset = 0
    while offset < e.size:
        n = min(CHUNK, e.size - offset)
        data = fs.read(e.path, offset, n)
        if not data:
            raise OSError(f"short read at {offset}")
        if len(data) > n:
            raise OSError(f"overlong read at {offset}")
        offset += len(data)
        yield data


def digest_files(
    fs: FileSystem, entries: Iterable[FileEntry], errors: list[str] | None = None,
    max_size: int | None = MAX_SIZE, *, activity: Activity | None = None,
) -> Iterator[tuple[FileEntry, Digests]]:
    """Stream allocated files; a bounded caller keeps its historical nonempty/file-size filters."""
    for e in entries:
        if e.kind != "file" or e.path == "/" or not e.allocated or (max_size is not None and not e.size):
            continue
        if max_size is not None and e.size > max_size:
            if errors is not None:
                errors.append(f"{e.path}: skipped, size {e.size} exceeds {max_size}")
            continue
        try:
            with span(activity, "hashes", e.path):
                digests = hash_chunks(file_chunks(fs, e))
            yield e, digests
        except OSError as exc:
            if errors is not None:
                errors.append(f"{e.path}: {exc}")


_KINDS = {"bad": "ioc_hash_match", "info": "hash_list_match", "good": "known_good_hash"}


def match_digests(
    db: HashDB, path: str, timestamp_ns: int | None, d: Digests, include_good: bool = False,
) -> Iterator[Artifact]:
    matches = db.lookup_digests(d)
    groups = (_group_hits(matches, include_good) if _group_hits else
              [(disp, [i for i, m in enumerate(matches) if m.disposition == disp])
               for disp in ("bad", "info", "good")])
    for disp, indices in groups:
        hit = [matches[i] for i in indices]
        if not hit or (disp == "good" and not include_good):
            continue
        yield Artifact(
            "detect.hashlist", _KINDS[disp], path, timestamp_ns,
            {"severity": "high" if disp == "bad" else "info", "md5": d.md5,
             "sha1": d.sha1, "sha256": d.sha256,
             "matches": [{"list": m.list, "algo": m.algo, "label": m.label} for m in hit]},
        )


def scan_hashes(
    fs: FileSystem, entries: Iterable[FileEntry], db: HashDB, errors: list[str] | None = None,
    max_size: int = MAX_SIZE, include_good: bool = False,
) -> Iterator[Artifact]:
    for e, d in digest_files(fs, entries, errors, max_size):
        yield from match_digests(db, e.path, e.mtime_ns, d, include_good)
