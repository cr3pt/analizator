"""Prioritize, never exclude, files recognized by the current hash-list pass."""
import hashlib
import json
import re
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Final

from analizator.contracts.types import FileEntry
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


KEY_BYTES: Final = 32
MAX_KEYS: Final = 524_288


HEADER_ROUTES: Final = ("evtx", "minidump")


def valid_header_routes(value: object) -> bool:
    return type(value) is list and bool(value) and value == [n for n in HEADER_ROUTES if n in value]


def key(path: str) -> bytes:
    return hashlib.sha256(path.encode("utf-8", "surrogatepass")).digest()


class KnownOrder:
    def __init__(self) -> None:
        self.keys: set[bytes] = set()
        self.overflow = False

    def add(self, path: str) -> None:
        if not self.overflow:
            self.keys.add(key(path))
            if len(self.keys) > MAX_KEYS:
                self.keys.clear()
                self.overflow = True

    def pack(self) -> bytes:
        return b"".join(sorted(self.keys))


def unpack(data: bytes) -> set[bytes]:
    if len(data) % KEY_BYTES or len(data) > KEY_BYTES * MAX_KEYS:
        raise ValueError("invalid scan priority list")
    return {data[i:i + KEY_BYTES] for i in range(0, len(data), KEY_BYTES)}


def stage(name: str, phase: str | None) -> str:
    return f"{name}_{phase}" if phase and name in FILE_ENGINES else name


def select(entries: Iterable[FileEntry], keys: set[bytes], phase: str) -> Iterator[FileEntry]:
    recognized = phase == "recognized"
    for entry in entries:
        # Other entry types retain their ordinary coverage/skip accounting in the first phase.
        match = bool(keys and entry.kind == "file" and entry.allocated and entry.size and key(entry.path) in keys)
        if match == recognized:
            yield entry
