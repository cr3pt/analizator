# FILE: src/analizator/expose.py
"""Read-only byte sources for `analizator expose` (T-070), independent of FUSE.

- DirectSource: plain RAW evidence read by the parent (O_RDONLY), nothing to decode.
- WorkerSource: containers and decrypted volumes, decoded by ONE long-lived sandboxed worker
  (fs task op "serve"); the parent asks for (offset, length) and validates every answer.
- Window: a partition as an offset window over another source.
Every source is read-only by construction: there is no write path anywhere.
"""
import base64
import binascii
import queue
import threading
from typing import Any

from analizator.contracts.types import Artifact, Partition
from analizator.worker.tasks.fs_dump import CHUNK, LEN_BITS

REPLY_TIMEOUT = 120.0
MAX_OFFSET = 1 << (63 - LEN_BITS)


class SourceError(OSError):
    pass


class DirectSource:
    def __init__(self, img: Any, part: Partition) -> None:
        self._img, self.offset, self.size = img, part.offset, part.length
        self.bytes_served = 0

    def read(self, offset: int, size: int) -> bytes:
        size = max(0, min(size, self.size - offset))
        data = bytes(self._img.read_at(self.offset + offset, size)) if size else b""
        self.bytes_served += len(data)
        return data

    def close(self) -> None:
        pass


class Window:
    def __init__(self, src: Any, offset: int, size: int) -> None:
        if (type(offset) is not int or type(size) is not int or offset < 0
                or size <= 0 or offset + size > src.size):
            raise SourceError("partition exceeds exposed view")
        self._src, self.offset, self.size = src, offset, size

    def read(self, offset: int, size: int) -> bytes:
        size = max(0, min(size, self.size - offset))
        return self._src.read(self.offset + offset, size) if size else b""

    def close(self) -> None:
        pass


class WorkerSource:
    """fs: a WorkerFs on the window to serve (it holds image, partition, sandbox and secret)."""

    def __init__(self, fs: Any, size: int, *, allow_smaller: bool = False) -> None:
        """size: the window; the worker then announces the served size (smaller once decrypted)."""
        if type(size) is not int or size <= 0:
            raise SourceError("invalid view size")
        self._limit, self._allow_smaller = size, allow_smaller
        if size >= MAX_OFFSET:
            raise SourceError("image too large for the serve channel (8 TiB)")
        self.size, self.bytes_served = size, 0
        self._fs = fs
        self._sized = threading.Event()
        fs.on_view_size = self._set_size
        self._req: queue.Queue[int | None] = queue.Queue()
        self._rep: queue.Queue[bytes | BaseException] = queue.Queue()
        self._lock = threading.Lock()
        self._want: tuple[int, int] | None = None
        self._failed: BaseException | None = None
        self.errors: list[str] = []
        self._thread = threading.Thread(target=self._serve, name="expose-worker", daemon=True)
        self._thread.start()
        if not self._sized.wait(REPLY_TIMEOUT):
            self.close()
            raise SourceError(f"worker did not start: {'; '.join(self.errors) or 'no answer'}")
        if self._failed is not None:
            raise SourceError(str(self._failed)) from self._failed

    def _set_size(self, n: int) -> None:
        if (self._sized.is_set() or type(n) is not int or not 0 < n <= self._limit
                or (n != self._limit and not self._allow_smaller)):
            raise SourceError("worker announced an invalid view size")
        self.size = n
        self._sized.set()

    def _serve(self) -> None:
        try:
            self.errors = self._fs.serve(self._req.get, self._chunk)
        except BaseException as exc:  # noqa: BLE001 - handed to the waiting reader
            self._failed = exc
            self._sized.set()
            self._rep.put(exc)
            return
        self._failed = self._failed or SourceError("worker stopped")
        self._sized.set()
        self._rep.put(SourceError("worker stopped"))

    def _chunk(self, a: Artifact) -> None:
        want, raw = self._want, a.data.get("b64")
        if want is None or a.data.get("offset") != want[0] or not isinstance(raw, str):
            self._rep.put(SourceError("serve: unexpected chunk"))
            return
        try:
            data = base64.b64decode(raw.encode("ascii"), validate=True)
        except (binascii.Error, UnicodeEncodeError):
            self._rep.put(SourceError("serve: bad base64"))
            return
        expect = min(want[1], self.size - want[0])
        self._rep.put(data if len(data) == expect else SourceError("serve: wrong chunk length"))

    def _one(self, offset: int, n: int) -> bytes:
        self._want = (offset, n)
        self._req.put(offset << LEN_BITS | n)
        try:
            got = self._rep.get(timeout=REPLY_TIMEOUT)
        except queue.Empty as exc:
            raise SourceError("worker did not answer") from exc
        if isinstance(got, BaseException):
            self._rep.put(got)  # every later read fails the same way
            raise SourceError(str(got)) from got
        return got

    def read(self, offset: int, size: int) -> bytes:
        size = max(0, min(size, self.size - offset))
        out = bytearray()
        with self._lock:
            while size > 0:
                n = min(size, CHUNK)
                out += self._one(offset, n)
                offset += n
                size -= n
        self.bytes_served += len(out)
        return bytes(out)

    def close(self) -> None:
        self._req.put(None)
        self._thread.join(timeout=30)
