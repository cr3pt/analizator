"""Bound the optional disk-scan caches without changing sandbox resource limits."""
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from threading import Lock

DEFAULT_EWF_CACHE = 16 << 20
MAX_EWF_CACHE = 512 << 20


_lock = Lock()
_reservations: dict[object, int] = {}


@contextmanager
def reserve_image(available: int, capacity: int) -> Iterator[None]:
    # Other planners also multiply available memory by 80%. Reserve now, before pages arrive.
    token = object()
    with _lock:
        _reservations[token] = max(0, available - (capacity * 5 + 3) // 4)
    try:
        yield
    finally:
        with _lock:
            del _reservations[token]


def available_memory() -> int:
    import psutil

    available = int(psutil.virtual_memory().available)
    group = Path("/sys/fs/cgroup")
    try:
        cap = int((group / "memory.max").read_text())
        used = int((group / "memory.current").read_text())
        available = min(available, max(0, cap - used))
    except (OSError, ValueError):
        pass
    with _lock:
        return min(available, min(_reservations.values(), default=available))


def cache_budget(worker_limit: int, available: int) -> int:
    """Optional data fits under the host budget and leaves room inside the worker for parsers."""
    return min(worker_limit // 4, max(0, available) * 4 // 5)


def ewf_cache_bytes(budget: int, index_bytes: int = 0) -> int:
    # Under pressure shrink even the historical cache; leave at least one read-ahead window.
    reserve = min(DEFAULT_EWF_CACHE, budget)
    return max(256 << 10, min(MAX_EWF_CACHE, max(reserve, budget - index_bytes)))
