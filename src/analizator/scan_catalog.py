"""One streamed metadata walk shared by isolated scan stages of a single job."""
from collections.abc import Callable, Iterator
from sys import getsizeof
from threading import Condition

from analizator.contracts.types import FileEntry
from analizator.worker.open_progress import current_progress

MAX_CATALOG = 256 << 20
Walk = Callable[[Callable[[FileEntry], None]], list[str]]


class ScanCatalog:
    def __init__(self, budget: int = MAX_CATALOG) -> None:
        self.budget = budget
        self.entries: list[FileEntry] = []
        self.cv = Condition()
        self.started = self.done = self.overflow = False
        self.failure: BaseException | None = None
        self.warnings: list[str] = []

    def _prefix(self) -> Iterator[FileEntry]:
        control = current_progress()
        i = 0
        while True:
            with self.cv:
                while i == len(self.entries) and not (self.done or self.overflow):
                    if control is not None and control.cancelled():
                        raise RuntimeError("shared scan walk cancelled")
                    self.cv.wait(0.1)
                if self.failure is not None:
                    raise RuntimeError("shared scan walk failed") from self.failure
                if i == len(self.entries):
                    return
                entry = self.entries[i]
                i += 1
            yield entry

    def _read(self, walk: Walk, sink: Callable[[FileEntry], None]) -> list[str]:
        def publish(entry: FileEntry) -> None:
            with self.cv:
                if not self.overflow:
                    self.budget -= 448 + getsizeof(entry.path)
                    if self.budget >= 0:
                        self.entries.append(entry)
                    else:
                        self.overflow = True
                    self.cv.notify_all()
            sink(entry)

        try:
            self.warnings = walk(publish)
        except BaseException as exc:
            with self.cv:
                self.failure = exc
            raise
        finally:
            with self.cv:
                self.done = True
                self.cv.notify_all()
        return self.warnings.copy()

    def walk(self, walk: Walk, sink: Callable[[FileEntry], None]) -> list[str]:
        with self.cv:
            first = not self.started
            self.started = True
        if first:
            # The first pool already reserves this process as its reader.
            return self._read(walk, sink)
        consumed = 0
        for e in self._prefix():
            sink(e)
            consumed += 1
        if not self.overflow:
            return self.warnings.copy()

        # An oversized catalog must never become an incomplete scan. Verify
        # and skip the streamed prefix, then resume feeding from this reader.
        i = 0

        def remainder(entry: FileEntry) -> None:
            nonlocal i
            if i < consumed:
                if self.entries[i] != entry:
                    raise ValueError("scan catalog prefix changed")
            else:
                sink(entry)
            i += 1

        warnings = walk(remainder)
        if i < consumed:
            raise ValueError("scan catalog prefix was shortened")
        return warnings

    def replay(self) -> Iterator[FileEntry]:
        yield from self._prefix()
        if self.overflow:
            # Serial replay is selected only when the catalog is complete.
            raise RuntimeError("cannot replay an incomplete scan catalog")

    def complete(self) -> bool:
        with self.cv:
            return self.done and not self.overflow and self.failure is None
