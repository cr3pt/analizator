"""One bounded metadata snapshot per read-only scan, plus signature resume boundaries."""
import hashlib
import sys
import time
from collections.abc import Callable, Iterator
from importlib import import_module
from typing import Any

from analizator.contracts.types import FileEntry
from analizator.plugins.registry import BY_NAME

MAX_INDEX = 384 << 20
SAVE_INTERVAL = 15.0


class ScanIndex:
    def __init__(self, fs: Any, budget: int, source: Callable[[], Iterator[FileEntry]] | None = None) -> None:
        self.fs = fs
        self.source = (lambda: fs.walk()) if source is None else source
        self.budget = budget
        self.entries: list[FileEntry] | None = None

    def walk(self) -> Iterator[FileEntry]:
        if self.entries is not None:
            yield from self.entries
            return
        if not self.budget:
            yield from self.source()
            return
        # Do not publish a partial walk, even if a detector returns early.
        entries: list[FileEntry] = []
        left = self.budget
        for entry in self.source():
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
    position = FileCursor(cursor)
    start = time.monotonic()
    for e in entries:
        if not position.advance(e):
            continue
        yield e
        now = time.monotonic()
        if now - start >= SAVE_INTERVAL:
            save(position.count, position.digest.hexdigest())
            start = now
    position.finish()


def candidate(name: str) -> Callable[[FileEntry], bool]:
    """Filter only entries a file-local parser always ignores; shared by both execution paths."""
    if (spec := BY_NAME.get(name)) is not None and spec.candidate:
        return getattr(import_module(spec.parser_module), spec.candidate)
    if name == "evtx":
        from analizator.plugins.standard.windows_evtx import is_evtx

        return is_evtx
    if name == "tcc":
        from analizator.plugins.standard.macos_tcc import is_tcc_entry

        return is_tcc_entry
    if name == "dsstore":
        return lambda e: e.kind == "file" and e.allocated and e.path.endswith("/.DS_Store")
    if name == "knowledgec":
        from analizator.plugins.standard.macos_knowledgec import KNOWLEDGE_DB

        return lambda e: e.kind == "file" and e.allocated and bool(KNOWLEDGE_DB.match(e.path))
    if name == "profiles":
        from analizator.plugins.standard.macos_profiles import classify

        return lambda e: e.kind == "file" and e.allocated and classify(e.path) is not None
    if name == "biome":
        from analizator.plugins.standard.macos_biome import _PATH

        return lambda e: e.kind == "file" and e.allocated and e.size >= 32 and bool(_PATH.search(e.path))
    if name == "btm":
        from analizator.plugins.standard.macos_btm import _BTM, _SFL

        return lambda e: e.kind == "file" and e.allocated and e.size > 0 and bool(_SFL.match(e.path) or _BTM.match(e.path))
    if name == "minidump":
        return lambda e: e.kind == "file" and e.allocated and e.size >= 32
    return lambda e: e.kind == "file"


def valid_file_resume(value: Any) -> bool:
    from analizator.scan_priority import FEED_ENGINES, PHASES, stage

    names = {stage(name, phase) for name in FEED_ENGINES for phase in (None, *PHASES)}
    return (type(value) is dict and value.keys() == {"name", "cursor"}
            and type(value["name"]) is str and value["name"] in names and valid_cursor(value["cursor"]))


class FileCursor:
    """Check that the already processed prefix still names the same immutable entries."""

    def __init__(self, value: list[Any] | None = None) -> None:
        self.skip, self.expected = value or [0, ""]
        self.count = 0
        self.digest = hashlib.sha256()

    def advance(self, entry: FileEntry) -> bool:
        self.count += 1
        self.digest.update(repr((entry.path, entry.inode, entry.kind, entry.size, entry.allocated, entry.mtime_ns))
                           .encode("utf-8", "surrogatepass"))
        if self.count == self.skip and self.digest.hexdigest() != self.expected:
            raise ValueError("file checkpoint differs from filesystem; use Rescan")
        return self.count > self.skip

    def finish(self) -> None:
        if self.count < self.skip:
            raise ValueError("file checkpoint exceeds filesystem; use Rescan")

    def mark(self) -> list[Any]:
        return [self.count, self.digest.hexdigest()]


def valid_cursor(value: Any) -> bool:
    return (type(value) is list and len(value) == 2 and type(value[0]) is int and 0 < value[0] < 2**62
            and type(value[1]) is str and len(value[1]) == 64
            and all(c in "0123456789abcdef" for c in value[1]))
