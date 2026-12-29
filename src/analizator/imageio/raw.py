"""Read-only RAW/dd image access (SPEC 4.1). No write method exists; fd is O_RDONLY."""
import os
import stat
import threading
from collections.abc import Iterator
from types import TracebackType

from analizator.contracts.types import ImageInfo

_FLAGS = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0)
CHUNK = 1 << 20


class RawImage:
    def __init__(self, path: str, sector_size: int = 512) -> None:
        self._path = path
        self._sector = sector_size
        self._fd: int | None = os.open(path, _FLAGS)
        self._lock = threading.Lock()
        try:
            self._size = os.lseek(self._fd, 0, os.SEEK_END)
            self.parallel_reads = hasattr(os, "pread") and stat.S_ISREG(os.fstat(self._fd).st_mode)
        except OSError:
            self.close()
            raise

    def info(self) -> ImageInfo:
        return ImageInfo(self._path, self._size, "raw", self._sector)

    def stat(self) -> os.stat_result:
        if self._fd is None:
            raise OSError("image is closed")
        return os.fstat(self._fd)

    def read_at(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0:
            raise ValueError("offset and size must be non-negative")
        if self._fd is None:
            raise ValueError("image is closed")
        size = min(size, max(0, self._size - offset))
        parts: list[bytes] = []
        while size > 0:
            buf = self._read(offset, size)
            if not buf:
                break
            parts.append(buf)
            offset += len(buf)
            size -= len(buf)
        return b"".join(parts)

    def _read(self, offset: int, size: int) -> bytes:
        assert self._fd is not None
        if hasattr(os, "pread"):
            return os.pread(self._fd, size, offset)
        with self._lock:
            os.lseek(self._fd, offset, os.SEEK_SET)
            return os.read(self._fd, size)

    def iter_chunks(self, chunk: int = CHUNK) -> Iterator[bytes]:
        offset = 0
        while offset < self._size:
            data = self.read_at(offset, chunk)
            if not data:
                return
            offset += len(data)
            yield data

    def close(self) -> None:
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None

    def __enter__(self) -> RawImage:
        return self

    def __exit__(
        self,
        et: type[BaseException] | None,
        ev: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()
