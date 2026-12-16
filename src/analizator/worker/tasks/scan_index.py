"""One bounded metadata snapshot per read-only scan, plus signature resume boundaries."""
import hashlib
import sys
import time
from collections.abc import Callable, Iterator
from typing import Any

from analizator.contracts.types import FileEntry

MAX_INDEX = 384 << 20
SAVE_INTERVAL = 15.0


class ScanIndex:
    def __init__(self, fs: Any, budget: int) -> None:
        self.fs = fs
        self.budget = budget
        self.entries: list[FileEntry] | None = None

    def walk(self) -> Iterator[FileEntry]:
        if self.entries is not None:
            yield from self.entries
            return
        if not self.budget:
            yield from self.fs.walk()
            return
        # Do not publish a partial walk, even if a detector returns early.
        entries: list[FileEntry] = []
        left = self.budget
        for entry in self.fs.walk():
            if left > 0:
                # Slotted entry, path string, six Python integers and list/allocator overhead.
                left -= sys.getsizeof(entry.path) + 448
                if left > 0:
                    entries.append(entry)
                else:
                    entries.clear()
                    self.budget = 0
            yield entry
        if getattr(self.fs, "errors", None):
            self.budget = 0
        if self.budget:
            self.entries = entries


def signature_entries(entries: Iterator[FileEntry], cursor: list[Any] | None,
                      save: Callable[[int, str], None]) -> Iterator[FileEntry]:
    """The detector requests the next entry only after all previous artifacts were emitted."""
    skip, expected = cursor or [0, ""]
    digest = hashlib.sha256()
    start = time.monotonic()
    count = 0
    for count, e in enumerate(entries, 1):
        digest.update(repr((e.path, e.inode, e.kind, e.size, e.allocated, e.mtime_ns)).encode(
            "utf-8", "surrogatepass"))
        if count <= skip:
            if count == skip and digest.hexdigest() != expected:
                raise ValueError("signature checkpoint differs from filesystem, use Rescan")
            continue
        yield e
        now = time.monotonic()
        if now - start >= SAVE_INTERVAL:
            save(count, digest.hexdigest())
            start = now
    if count < skip:
        raise ValueError("signature checkpoint exceeds filesystem, use Rescan")


def valid_cursor(value: Any) -> bool:
    return (type(value) is list and len(value) == 2 and type(value[0]) is int and 0 < value[0] < 2**62
            and type(value[1]) is str and len(value[1]) == 64
            and all(c in "0123456789abcdef" for c in value[1]))
