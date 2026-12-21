# FILE: src/analizator/imageio/blob.py
"""Byte sources under the container readers (T-037a).

A container reader (DMG, VMDK, qcow2, VHD, VHDX, .sparseimage, sparsebundle) never opens a path
itself: it reads its file(s) through a Blob. In the parent a Blob is a file opened O_RDONLY; in the
parser worker it is the same file served over IPC (T-037b), so the decoder can run sandboxed.
"""
import os
import re
import stat
import threading
from typing import Protocol

_FLAGS = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0)
# Names a BlobDir may resolve: fixed sparsebundle members only, never names taken from evidence.
_DIR_NAME = re.compile(r"Info\.plist|token|bands/[0-9a-f]{1,16}")


class Blob(Protocol):
    name: str
    size: int
    closed: bool

    def pread(self, n: int, offset: int) -> bytes: ...

    def close(self) -> None: ...


class BlobDir(Protocol):
    name: str

    def open(self, member: str) -> Blob | None:
        """The member file, or None when it does not exist."""
        ...

    def close(self) -> None: ...


class FileBlob:
    def __init__(self, path: str, *, regular_only: bool = False) -> None:
        self.name = path
        flags = _FLAGS
        if regular_only:
            flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        self._fd = os.open(path, flags)
        self._lock = threading.Lock()  # Windows has no os.pread: seek + read under a lock
        self.closed = False
        try:
            info = os.fstat(self._fd)
            if regular_only and not stat.S_ISREG(info.st_mode):
                raise OSError("expected regular file")
            self.size = info.st_size
        except OSError:
            self.close()
            raise

    def stat(self) -> os.stat_result:
        return os.fstat(self._fd)

    def pread(self, n: int, offset: int) -> bytes:
        if self.closed:
            raise ValueError("image is closed")
        if n < 0 or offset < 0:
            raise ValueError("offset and size must be non-negative")
        if hasattr(os, "pread"):
            return os.pread(self._fd, n, offset)
        with self._lock:
            os.lseek(self._fd, offset, os.SEEK_SET)
            return os.read(self._fd, n)

    def close(self) -> None:
        if not self.closed:
            self.closed = True
            os.close(self._fd)


class FileDir:
    """Members of a directory image (sparsebundle) as FileBlobs; open descriptors are bounded."""

    def __init__(self, path: str, max_open: int = 64) -> None:
        self.name, self._max = path, max_open
        self._open: dict[str, FileBlob] = {}

    def open(self, member: str) -> FileBlob | None:
        if not _DIR_NAME.fullmatch(member):
            raise ValueError(f"invalid member name {member!r}")
        blob = self._open.get(member)
        if blob is not None:
            return blob
        if len(self._open) >= self._max:
            self.close()
        try:
            blob = FileBlob(os.path.join(self.name, *member.split("/")))
        except FileNotFoundError:
            return None
        self._open[member] = blob
        return blob

    def close(self) -> None:
        for b in self._open.values():
            b.close()
        self._open.clear()


def as_blob(src: str | Blob) -> Blob:
    return FileBlob(src) if isinstance(src, str) else src
