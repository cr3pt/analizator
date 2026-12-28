"""Prioritize, never exclude, files recognized by the current hash-list pass."""
import hashlib
from collections.abc import Iterable, Iterator
from typing import Final

from analizator.contracts.types import FileEntry

FILE_ENGINES: Final = ("signatures", "macho", "binids", "clamav", "yara")
# These parsers do not aggregate across input files or share a global result cap.
SHARDABLE: Final = {
    "macho": "detect.macho",
    "evtx": "windows.evtx",
    "tcc": "macos.tcc",
    "knowledgec": "macos.knowledgec",
    "dsstore": "macos.dsstore",
    "minidump": "windows.minidump",
    "profiles": "macos.profiles",
    "btm": "macos.btm",
    "biome": "macos.biome",
}
# These path-selected artifacts usually have only a handful of inputs. A large
# reservation just for discovering them stalls other stages without adding work.
SPARSE_SHARDS: Final = frozenset({"tcc", "knowledgec", "dsstore", "profiles", "btm", "biome"})
FEED_ENGINES: Final = frozenset(FILE_ENGINES) | SHARDABLE.keys()
PHASES: Final = ("unrecognized", "recognized")
FILE: Final = "scan-priority.bin"
KEY_BYTES: Final = 32
MAX_KEYS: Final = 524_288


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
