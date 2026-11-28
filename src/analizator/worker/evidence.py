"""Evidence read handlers for the worker (SPEC 4.5, T-012d).

The worker gets NO path and NO descriptor of the evidence: it sends read(offset, length) over IPC
and the parent answers from an ImageSource or one file of a FileSystem. Handlers plug into
supervisor.run_worker(on_read=...) and signal problems by raising EvidenceReadError (the
supervisor turns any exception into an ErrorMsg without leaking its text to the worker).

What this does NOT do: it cannot stop a worker that learns the path some other way from opening
the image itself. Denying that is the job of the OS sandbox (T-012e, e2, e3).
"""
from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING

from analizator.ipc.messages import MAX_READ, ReadRequest

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem, ImageSource


class EvidenceReadError(ValueError):
    """Request outside the window, too large, or the source misbehaved."""


class EvidenceReadHandler:
    """Bounded read-only window of `size` bytes served by `read(offset, length) -> bytes`."""

    def __init__(self, size: int, read: Callable[[int, int], bytes], max_read: int = MAX_READ) -> None:
        if size < 0 or not 0 < max_read <= MAX_READ:
            raise ValueError("invalid window size or max_read")
        self._size, self._read, self._max_read = size, read, max_read
        self.requests = 0
        self.bytes_served = 0

    @property
    def size(self) -> int:
        return self._size

    def __call__(self, req: ReadRequest) -> bytes:
        self.requests += 1
        offset, length = req.offset, req.length
        if offset < 0 or length < 0:
            raise EvidenceReadError("negative offset or length")
        if length > self._max_read:
            raise EvidenceReadError("read larger than max_read")
        if offset + length > self._size:
            raise EvidenceReadError("read beyond end of evidence")
        if length == 0:
            return b""
        data = self._read(offset, length)
        if len(data) != length:
            raise EvidenceReadError("source returned a different number of bytes")
        self.bytes_served += length
        return data


def image_handler(source: ImageSource, *, offset: int = 0, length: int | None = None,
                  max_read: int = MAX_READ) -> EvidenceReadHandler:
    """Window [offset, offset+length) of an image (e.g. one partition); worker offsets start at 0."""
    total = source.info().size
    if length is None:
        length = total - offset
    if offset < 0 or length < 0 or offset + length > total:
        raise ValueError("window outside the image")
    return EvidenceReadHandler(length, lambda o, n: source.read_at(offset + o, n), max_read)


def file_handler(fs: FileSystem, path: str, *, max_read: int = MAX_READ) -> EvidenceReadHandler:
    """The content of one regular file of a filesystem; size is fixed at creation time."""
    entry = fs.stat(path)
    if entry.kind != "file":
        raise EvidenceReadError("not a regular file")
    return EvidenceReadHandler(entry.size, lambda o, n: fs.read(path, o, n), max_read)
