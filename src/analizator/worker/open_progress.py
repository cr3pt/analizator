"""Per-open parent-side counters for a background thread, independent of Qt.

Counts read requests and bytes returned by the evidence handler. This is IPC
traffic, including rereads, not the logical position in a compressed image.
No paths, payloads, worker text, or unlock parameters are retained.
"""
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager

_local = threading.local()


class OpenProgress:
    def __init__(self, *, parent: OpenProgress | None = None) -> None:
        self._parent = parent
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._requests = self._bytes = 0
        self._stages: list[tuple[str, float]] = []

    def stage(self, name: object) -> None:
        # Worker data is untrusted. Never display arbitrary names or grow without bound.
        allowed = ("container", "volume", "metadata", "unlock", "filesystem", "root")
        if type(name) is not str or name not in allowed:
            return
        with self._lock:
            if len(self._stages) < 16:
                self._stages.append((name, time.monotonic()))

    def stages(self) -> list[tuple[str, float]]:
        with self._lock:
            return self._stages.copy()

    @contextmanager
    def track(self) -> Iterator[None]:
        """Scope tracking to synchronous supervisor calls made by this thread."""
        previous = current_progress()
        _local.progress = self
        try:
            yield
        finally:
            _local.progress = previous

    def cancel(self) -> None:
        self._stop.set()

    def cancelled(self) -> bool:
        return self._stop.is_set() or (self._parent is not None and self._parent.cancelled())

    def record(self, length: int) -> None:
        with self._lock:
            self._requests += 1
            self._bytes += length

    def snapshot(self) -> tuple[int, int]:
        with self._lock:
            return self._requests, self._bytes


def current_progress() -> OpenProgress | None:
    return getattr(_local, "progress", None)
