# FILE: src/analizator/filelock.py
"""Exclusive lock between processes on a small lock file (fcntl on POSIX, msvcrt on Windows).

Several analizator processes may write one case at once (a scan in the background while the GUI
adds a tag), so appends to the audit hash chain are serialised by this lock.
"""
import contextlib
import os
import sys
import time
from collections.abc import Iterator


@contextlib.contextmanager
def locked(path: str, timeout: float = 60.0, *, shared: bool = False) -> Iterator[None]:
    """Hold a lock on path (created if missing); POSIX also supports shared readers."""
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        _acquire(fd, timeout, shared)
        try:
            yield
        finally:
            _release(fd)
    finally:
        os.close(fd)


def _acquire(fd: int, timeout: float, shared: bool) -> None:
    deadline = time.monotonic() + timeout
    while True:
        try:
            _try_lock(fd, shared)
            return
        except OSError:
            if time.monotonic() >= deadline:
                raise TimeoutError("another analizator process holds the case lock") from None
            time.sleep(0.02)


if sys.platform == "win32":
    import msvcrt

    def _try_lock(fd: int, shared: bool) -> None:
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)

    def _release(fd: int) -> None:
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
else:
    import fcntl

    def _try_lock(fd: int, shared: bool) -> None:
        fcntl.flock(fd, (fcntl.LOCK_SH if shared else fcntl.LOCK_EX) | fcntl.LOCK_NB)

    def _release(fd: int) -> None:
        fcntl.flock(fd, fcntl.LOCK_UN)
