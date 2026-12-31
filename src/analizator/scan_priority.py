"""Prioritize, never exclude, files recognized by the current hash-list pass."""
import hashlib
import json
import mmap
import re
import sqlite3
from bisect import bisect_right
from collections.abc import Container, Iterable, Iterator
from pathlib import Path
from typing import Final

from analizator.contracts.types import FileEntry
from analizator.native_core import kernel
from analizator.plugins.registry import BUILTINS

# These stages need the intact volume, or aggregate several files into one finding.
# A split would lose cross-file context or reset a volume-wide result limit.
WHOLE_SCOPE: Final = frozenset({
    "mft", "usnjrnl", "logfile", "ntfsindex", "apfsmeta", "pagefile",
    "ransomware", "mail", "trash", "webstorage", "winactivity", "unifiedlog",
    "fsevents", "journal", "authlog", "syslog", "packages",
})
FILE_ENGINES: Final = tuple(spec.id for spec in BUILTINS
                            if spec.strategy != "parent" and spec.id not in WHOLE_SCOPE
                            and not spec.id.startswith("deep_"))
# These parsers do not aggregate across input files or share a global result cap.
SHARDABLE: Final = {spec.id: spec.artifact_modules[0] for spec in BUILTINS if spec.pool in ("sparse", "files")}
# Sparse path-selected artifacts usually have only a handful of inputs.
SPARSE_SHARDS: Final = frozenset(spec.id for spec in BUILTINS if spec.pool == "sparse")
FEED_ENGINES: Final = frozenset(spec.id for spec in BUILTINS if spec.priority) | SHARDABLE.keys()
PHASES: Final = ("unrecognized", "recognized")
FILE: Final = "scan-priority.bin"
FUSED_HASH_POLICY: Final = "nsrl-priority-v4-all-allocated"
REVIEW_MARKER: Final = "nsrl-review-ready: "
_REVIEW_KEY = re.compile(r"scan:[0-9a-f]{64}", re.ASCII)


def review_key(output: Iterable[str]) -> str | None:
    tokens = [line.removeprefix(REVIEW_MARKER) for line in output if line.startswith(REVIEW_MARKER)]
    return tokens[0] if len(tokens) == 1 and _REVIEW_KEY.fullmatch(tokens[0]) else None


def review_scope_key(image: str, partition: int | None, volume: int, snapshot: str | None,
                     shadow: int | None) -> str:
    fields = [str(Path(image).absolute()), partition or 0, volume, snapshot, shadow]
    return "nsrl-review:" + hashlib.sha256(json.dumps(fields).encode()).hexdigest()


def review_options_stamp(disabled: Iterable[str], hashdb: str | None, yara: str | None,
                         clamav: str | None, preliminary: bool) -> str:
    # Only a normalized stamp is saved to the case; the GUI uses its locally
    # approved settings, never paths or credentials read back from case.db.
    fields = [sorted(set(disabled)), hashdb, yara, clamav, preliminary]
    return hashlib.sha256(json.dumps(fields).encode()).hexdigest()


_contains_key = kernel("contains_key")
KEY_BYTES: Final = 32
MEMORY_KEYS: Final = 65_536
_BLOCK_BYTES: Final = 128 * KEY_BYTES


HEADER_ROUTES: Final = ("evtx", "minidump")


def valid_header_routes(value: object) -> bool:
    return type(value) is list and bool(value) and value == [n for n in HEADER_ROUTES if n in value]


_path_key = kernel("path_key")


def key(path: str) -> bytes:
    encoded = path.encode("utf-8", "surrogatepass")
    return _path_key(encoded) if _path_key else hashlib.sha256(encoded).digest()


class KnownOrder:
    """Sort/deduplicate in the case connection, keeping only a small insert buffer."""

    def __init__(self, db: sqlite3.Connection | None = None) -> None:
        self.db = db
        self.keys: set[bytes] = set()
        if db is not None:
            db.execute("CREATE TEMP TABLE IF NOT EXISTS nsrl_order (k BLOB PRIMARY KEY) WITHOUT ROWID")
            db.execute("DELETE FROM temp.nsrl_order")

    def add(self, path: str) -> None:
        self.keys.add(key(path))
        if self.db is not None and len(self.keys) >= MEMORY_KEYS:
            self._flush()

    def _flush(self) -> None:
        assert self.db is not None
        self.db.executemany("INSERT OR IGNORE INTO temp.nsrl_order VALUES (?)", ((k,) for k in self.keys))
        self.keys.clear()

    def pack(self) -> bytes:
        if self.db is None:
            return b"".join(sorted(self.keys))
        self._flush()
        # One compact IPC snapshot shared by all parallel readers.
        result = bytearray()
        for row in self.db.execute("SELECT k FROM temp.nsrl_order ORDER BY k"):
            result.extend(row[0])
        return bytes(result)


class _SortedKeys:
    def __init__(self, data: bytes | mmap.mmap) -> None:
        self.data = data
        self._starts: list[bytes] = []
        self._warmup = 0
        # Sampling every block faults in the entire snapshot. Start with
        # direct probes and defer that cost for short scans (one probe
        # per 64 blocks, scaled to the size of the read-only mapping).
        if _contains_key and isinstance(data, mmap.mmap) and len(data) > MEMORY_KEYS * KEY_BYTES:
            with memoryview(data) as view:
                if view.readonly:
                    self._warmup = len(data) // (64 * _BLOCK_BYTES)

    def __contains__(self, value: object) -> bool:
        if not isinstance(value, bytes):
            return False
        if _contains_key and type(value) is bytes:
            if self._starts:
                block = max(0, bisect_right(self._starts, value) - 1)
                start = block * _BLOCK_BYTES
                return _contains_key(self.data[start:start + _BLOCK_BYTES], value)
            if self._warmup and len(value) == KEY_BYTES:
                self._warmup -= 1
                if not self._warmup:
                    self._starts = [self.data[i:i + KEY_BYTES] for i in range(0, len(self.data), _BLOCK_BYTES)]
            return _contains_key(self.data, value)
        lo, hi = 0, len(self.data) // KEY_BYTES
        while lo < hi:
            mid = (lo + hi) // 2
            item = self.data[mid * KEY_BYTES:(mid + 1) * KEY_BYTES]
            if item == value:
                return True
            if item < value:
                lo = mid + 1
            else:
                hi = mid
        return False


def unpack(data: bytes | mmap.mmap) -> Container[bytes]:
    if len(data) % KEY_BYTES:
        raise ValueError("invalid scan priority list")
    if len(data) > KEY_BYTES * MEMORY_KEYS:
        return _SortedKeys(data)
    return {data[i:i + KEY_BYTES] for i in range(0, len(data), KEY_BYTES)}


def stage(name: str, phase: str | None) -> str:
    return f"{name}_{phase}" if phase and name in FILE_ENGINES else name


def select(entries: Iterable[FileEntry], keys: Container[bytes], phase: str) -> Iterator[FileEntry]:
    recognized = phase == "recognized"
    for entry in entries:
        # Other entry types retain their ordinary coverage/skip accounting in the first phase.
        match = bool(keys and entry.kind == "file" and entry.allocated and entry.size and key(entry.path) in keys)
        if match == recognized:
            yield entry
