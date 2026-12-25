# FILE: src/analizator/worker/tasks/fs_progress.py
"""Progress of a long fs op (scan, digests) for the time-left estimate (scan_eta.py).

For an ETA, a metadata-only walk counts files and bytes before the first step. Without
an ETA, the plan is sent immediately. Each step then reports how far its walk got. Reports go to `emit`
as plain dicts, at most every EVERY seconds plus at every step's start and end of walk:
  {"phase": "count", "files": n}
  {"phase": "plan", "steps": [names], "files": N, "bytes": B, "seconds": count time}
  {"phase": "step", "step": i, "files": done, "bytes": done}
"""
import time
from collections.abc import Callable, Iterable, Iterator
from typing import Any

from analizator.contracts.types import FileEntry
from analizator.worker.tasks.scan_index import ScanIndex

EVERY = 0.5
Emit = Callable[[dict[str, Any]], None]


def content_bytes(e: FileEntry) -> int:
    """Bytes a content step (YARA, ClamAV, hashes) reads for e; the same rule as digest_files."""
    return e.size if e.kind == "file" and e.allocated and e.size > 0 else 0


class Tracker:
    def __init__(self, emit: Emit, clock: Callable[[], float] = time.monotonic) -> None:
        self.emit, self.clock = emit, clock
        self.step = -1
        self._last = 0.0

    def _due(self) -> bool:
        now = self.clock()
        if now - self._last < EVERY:
            return False
        self._last = now
        return True

    def plan(self, fs: Any, steps: list[str], *, count_first: bool = True) -> None:
        start = self.clock()
        files = size = 0
        if count_first:
            for e in fs.walk():
                files += 1
                size += content_bytes(e)
                if self._due():
                    self.emit({"phase": "count", "files": files})
        report: dict[str, Any] = {"phase": "plan", "steps": steps, "files": files, "bytes": size,
                  "seconds": round(self.clock() - start, 3)}
        if isinstance(fs, ScanIndex):
            report["indexed"] = fs.entries is not None
        self.emit(report)

    def walk(self, entries: Iterable[FileEntry]) -> Iterator[FileEntry]:
        """Next step, reported now: some detectors never iterate the entries (they stat fixed paths).
        Entries pass through; one counts as done once the next one is asked for."""
        self.step += 1
        self.emit({"phase": "step", "step": self.step, "files": 0, "bytes": 0})
        self._last = self.clock()
        return self._pass(self.step, entries)

    def _pass(self, step: int, entries: Iterable[FileEntry]) -> Iterator[FileEntry]:
        files = size = 0
        for e in entries:
            yield e
            files += 1
            size += content_bytes(e)
            if self._due():
                self.emit({"phase": "step", "step": step, "files": files, "bytes": size})
        self.emit({"phase": "step", "step": step, "files": files, "bytes": size})


class NoTracker:
    """Progress off: entries pass through untouched."""

    def plan(self, fs: Any, steps: list[str], *, count_first: bool = True) -> None:
        pass

    def walk(self, entries: Iterable[FileEntry]) -> Iterator[FileEntry]:
        return iter(entries)
