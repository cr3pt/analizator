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
from typing import TYPE_CHECKING, Any

from analizator.ipc.messages import MAX_READ, ReadRequest

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem, ImageSource


class EvidenceReadError(ValueError):
    """Request outside the window, too large, or the source misbehaved."""


class EvidenceReadHandler:
    """Bounded read-only window of `size` bytes served by `read(offset, length) -> bytes`."""

    def __init__(self, size: int, read: Callable[[int, int], bytes], max_read: int = MAX_READ, *,
                 parallel_reads: bool = False) -> None:
        if size < 0 or not 0 < max_read <= MAX_READ:
            raise ValueError("invalid window size or max_read")
        self._size, self._read, self._max_read = size, read, max_read
        self.parallel_reads = parallel_reads
        self.requests = 0
        self.bytes_served = 0

    @property
    def size(self) -> int:
        return self._size

    def __call__(self, req: ReadRequest) -> bytes:
        self.requests += 1
        offset, length = req.offset, req.length
        if req.file:
            raise EvidenceReadError("this evidence has a single file")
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
                  max_read: int = MAX_READ, cache: Any = None) -> EvidenceReadHandler:
    """Window [offset, offset+length) of an image (e.g. one partition); worker offsets start at 0."""
    from analizator.imageio.raw import RawImage

    total = source.info().size
    if length is None:
        length = total - offset
    if offset < 0 or length < 0 or offset + length > total:
        raise ValueError("window outside the image")
    def read(o: int, n: int) -> bytes:
        if cache is not None:
            try:
                return cache.read_at(offset + o, n)
            except (OSError, RuntimeError, MemoryError):
                # Retry only the authorized range. A bad adjacent sector must not hide good bytes.
                try:
                    retry = cache.logical_retry or source.read_at
                    data = retry(offset + o, n)
                    if len(data) != n:
                        raise OSError("short logical retry")
                    return data
                except (OSError, RuntimeError, MemoryError):
                    with cache.lock:
                        cache.unreadable.add((offset + o, n))
                    raise
        return source.read_at(offset + o, n)

    return EvidenceReadHandler(length, read, max_read,
                               parallel_reads=(cache is not None and cache.logical_retry is not None)
                               or (type(source) is RawImage and source.parallel_reads))


def file_handler(fs: FileSystem, path: str, *, max_read: int = MAX_READ) -> EvidenceReadHandler:
    """The content of one regular file of a filesystem; size is fixed at creation time."""
    entry = fs.stat(path)
    if entry.kind != "file":
        raise EvidenceReadError("not a regular file")
    return EvidenceReadHandler(entry.size, lambda o, n: fs.read(path, o, n), max_read)


# --- File sets (T-037b): the worker decodes the container, the parent only serves file bytes ----
SINGLE_FILE_KINDS = frozenset({"dmg", "encrypted-dmg", "vdi", "hds", "vmdk", "qcow2", "vhd", "vhdx", "sparseimage"})
DIR_KINDS = frozenset({"sparsebundle"})
SEGMENT_KINDS = frozenset({"e01", "ex01", "aff4"})  # file i = segment i (pyewf.glob order; AFF4: striped set)
MAX_SEGMENTS = 20_000
_DIR_FIXED = ("Info.plist", "token")  # sparsebundle: file 0, 1; file 2 + n = bands/<n in hex>


def dir_member(index: int) -> str:
    """Name of file `index` of a directory image; the worker uses the same numbering."""
    return _DIR_FIXED[index] if index < len(_DIR_FIXED) else f"bands/{index - len(_DIR_FIXED):x}"


class FileSetHandler:
    """Read-only access to the files of one container image, by index (worker.container).

    Reads past the end of a file are short (the decoder sees a short read, as with pread) and a
    missing file reads as empty; the worker learns sizes and existence through stat()."""

    def __init__(self, kind: str, path: str, max_read: int = MAX_READ) -> None:
        from analizator.imageio.blob import FileBlob, FileDir

        if kind not in SINGLE_FILE_KINDS | DIR_KINDS | SEGMENT_KINDS:
            raise ValueError(f"not a container kind: {kind}")
        self.kind, self._max_read = kind, max_read
        self._dir = FileDir(path) if kind in DIR_KINDS else None
        self._file = None if self._dir or kind in SEGMENT_KINDS else FileBlob(path)
        self.members = [path]
        self._segments: list[Any] = []
        if kind == "aff4":
            from analizator.imageio.aff4 import segment_names

            self.members = list(segment_names(path))
            self._segments = [FileBlob(n) for n in self.members]
        elif kind in SEGMENT_KINDS:
            from analizator.imageio.ewf import load_pyewf

            names = list(load_pyewf().glob(path))  # segment NAMES from the path; no content parsed
            if not names or len(names) > MAX_SEGMENTS:
                raise ValueError(f"EWF segment set of {path} not found or too large")
            self.members = names
            self._segments = [FileBlob(n) for n in names]
        self.requests = 0
        self.bytes_served = 0

    def fixed_members(self) -> tuple[tuple[str, Any], ...] | None:
        """Container member paths and their opened descriptors, if each member is fixed."""
        if self._dir is not None:
            return None
        return tuple(zip(self.members, self._segments or [self._file], strict=True))

    @property
    def parallel_reads(self) -> bool:
        # Fixed descriptors use position-independent pread. A FileDir can evict and
        # close descriptors, and must stay behind the shared lock.
        import os

        return self._dir is None and hasattr(os, "pread")

    def _blob(self, index: int) -> Any:
        if self._dir is not None:
            return self._dir.open(dir_member(index))
        if self._segments:
            return self._segments[index] if index < len(self._segments) else None
        if index != 0:
            raise EvidenceReadError("file index out of range")
        return self._file

    def __call__(self, req: ReadRequest) -> bytes:
        self.requests += 1
        if req.length > self._max_read:
            raise EvidenceReadError("read larger than max_read")
        blob = self._blob(req.file)
        data = b"" if blob is None or req.length == 0 else blob.pread(req.length, req.offset)
        self.bytes_served += len(data)
        return data

    def stat(self, index: int) -> int | None:
        blob = self._blob(index)
        return None if blob is None else int(blob.size)

    def close(self) -> None:
        for res in (self._dir, self._file, *self._segments):
            if res is not None:
                res.close()
