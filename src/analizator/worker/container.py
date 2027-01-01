# FILE: src/analizator/worker/container.py
"""Container decoding INSIDE the sandboxed worker (T-037b).

The parent serves only raw bytes of the container's files (worker.evidence.FileSetHandler); the
DMG (also encrypted)/VDI/HDS/VMDK/qcow2/VHD/VHDX/.sparseimage/sparsebundle decoders run here, so a hostile container
attacks a sandboxed process, not the examiner's. Window then exposes one partition of the
decoded disk to the filesystem parsers, with offsets starting at 0.
"""
from collections import OrderedDict
from io import BytesIO
from typing import Any

from analizator.contracts.types import ImageInfo
from analizator.ipc.messages import MAX_READ
from analizator.native_core import kernel
from analizator.scan_resources import DEFAULT_EWF_CACHE
from analizator.worker.client import Channel, RemoteReadError
from analizator.worker.evidence import (
    DIR_KINDS,
    MAX_SEGMENTS,
    SEGMENT_KINDS,
    SINGLE_FILE_KINDS,
    dir_member,
)

_join_blocks = kernel("join_blocks")
KINDS = SINGLE_FILE_KINDS | DIR_KINDS | SEGMENT_KINDS


class RemoteBlob:
    """imageio.blob.Blob for evidence file `index`, read through the parent.

    Small reads (table entries, headers, raw extents read by TSK) are served from an LRU cache of
    aligned windows, as in client.RemoteImage: every miss is one IPC round trip."""

    WINDOW = 256 << 10

    def __init__(self, ch: Channel, index: int, size: int, cache_windows: int = 64) -> None:
        self._ch, self._index, self._cap = ch, index, cache_windows
        self.name, self.size, self.closed = f"<ipc:{index}>", size, False
        self._cache: OrderedDict[int, bytes] = OrderedDict()

    def pread(self, n: int, offset: int) -> bytes:
        if self.closed:
            raise ValueError("image is closed")
        if n < 0 or offset < 0:
            raise ValueError("offset and size must be non-negative")
        w = self.WINDOW
        if n < w and self._cap > 0:
            end = min(offset + n, self.size)
            return b"".join(self._win(s)[max(offset - s, 0):end - s] for s in range(offset - offset % w, end, w))
        return self._direct(n, offset)

    def _win(self, start: int) -> bytes:
        data = self._cache.get(start)
        if data is None:
            data = self._direct(self.WINDOW, start)
            self._cache[start] = data
            if len(self._cache) > self._cap:
                self._cache.popitem(last=False)
        else:
            self._cache.move_to_end(start)
        return data

    def _direct(self, n: int, offset: int) -> bytes:
        # A segment may return partial data. Accumulate only bytes received.
        out = None
        while n > 0:
            data = self._ch.read(offset, min(n, MAX_READ), self._index)
            if not data:
                break
            offset += len(data)
            n -= len(data)
            if out is None:
                if not n:
                    return data
                out = BytesIO()
            out.write(data)
            del data
        return out.getvalue() if out is not None else b""

    def close(self) -> None:
        self.closed = True
        self._cache.clear()


class _EwfBlob(RemoteBlob):
    """Use one bounded LRU per open image, keyed by segment and physical offset.

    Sparse descriptor probes pull 64 KiB. Consecutive chunk reads batch up to
    256 KiB to amortize IPC framing. The worker caches only raw file bytes.
    """

    PAGE = 64 << 10
    CAPACITY = DEFAULT_EWF_CACHE // PAGE

    def __init__(self, ch: Channel, index: int, size: int,
                 pages: OrderedDict[tuple[int, int], bytes], capacity: int | None = None) -> None:
        super().__init__(ch, index, size, cache_windows=0)
        self._pages = pages
        self._capacity = capacity
        self._next = -1

    def pread(self, n: int, offset: int) -> bytes:
        if self.closed or n < 0 or offset < 0:
            return super().pread(n, offset)
        end = min(offset + n, self.size)
        if offset >= end:
            return b""
        sequential = offset == self._next
        self._next = -1
        if end - offset >= self.WINDOW:
            data = self._direct(end - offset, offset)
            if len(data) != end - offset:
                raise RemoteReadError("short EWF segment read")
            self._next = end
            return data
        first = offset - offset % self.PAGE
        if end <= first + self.PAGE:
            key = (self._index, first)
            page = self._pages.get(key)
            if page is not None:
                self._pages.move_to_end(key)
                self._next = end
                return page[offset - first:end - first]
        # Partial pages otherwise get copied twice. Small ranges are
        # cheaper to slice in Python than to marshal across PyO3.
        native = _join_blocks and end - offset >= 32768 and end > first + self.PAGE
        parts = []
        spans = []
        for start in range(first, end, self.PAGE):
            key = (self._index, start)
            if key not in self._pages:
                limit = min(self.size, start + self.WINDOW)
                if not sequential:
                    limit = min(limit, ((end - 1) // self.PAGE + 1) * self.PAGE)
                self._fill(start, limit)
            self._pages.move_to_end(key)
            page = self._pages[key]
            if native:
                spans.append((page, max(0, offset - start), min(self.PAGE, end - start)))
            else:
                parts.append(page[max(0, offset - start):end - start])
        result = _join_blocks(spans) if native else b"".join(parts)
        self._next = end
        return result

    def _fill(self, start: int, limit: int) -> None:
        for pos in range(start + self.PAGE, limit, self.PAGE):
            if (self._index, pos) in self._pages:
                limit = pos
                break
        data = self._direct(limit - start, start)
        if len(data) != limit - start:
            raise RemoteReadError("short EWF segment read")
        for i in range(0, len(data), self.PAGE):
            self._pages[self._index, start + i] = data[i:i + self.PAGE]
            if len(self._pages) > (self.CAPACITY if self._capacity is None else self._capacity):
                self._pages.popitem(last=False)

    def close(self) -> None:
        super().close()
        for key in list(self._pages):
            if key[0] == self._index:
                del self._pages[key]


class RemoteDir:
    """imageio.blob.BlobDir of a directory image, members numbered as in worker.evidence."""

    def __init__(self, ch: Channel) -> None:
        self._ch, self.name = ch, "<ipc>"
        self._index = {dir_member(i): i for i in range(2)}
        self._sizes: dict[int, int | None] = {}

    def open(self, member: str) -> RemoteBlob | None:
        i = self._index.get(member)
        if i is None:
            if not member.startswith("bands/"):
                raise ValueError(f"invalid member name {member!r}")
            i = 2 + int(member[6:], 16)
        if i not in self._sizes:
            if len(self._sizes) > 4096:
                self._sizes.clear()
            self._sizes[i] = self._ch.stat(i)
        size = self._sizes[i]
        return None if size is None else RemoteBlob(self._ch, i, size)

    def close(self) -> None:
        self._sizes.clear()


def open_container(ch: Channel, kind: str, secret: str | None = None, *,
                   ewf_cache_bytes: int = DEFAULT_EWF_CACHE) -> Any:
    """Decoded ImageSource of a container whose files the parent serves; secret = DMG password."""
    from analizator import imageio

    if kind in DIR_KINDS:
        return imageio.SparseBundleImage(RemoteDir(ch))
    if kind in SEGMENT_KINDS:
        blobs: list[RemoteBlob] = []
        pages: OrderedDict[tuple[int, int], bytes] = OrderedDict()
        while len(blobs) <= MAX_SEGMENTS and (size := ch.stat(len(blobs))) is not None:
            if kind == "aff4":
                blobs.append(RemoteBlob(ch, len(blobs), size))
            else:
                blobs.append(_EwfBlob(ch, len(blobs), size, pages, ewf_cache_bytes // _EwfBlob.PAGE))
        if not blobs or len(blobs) > MAX_SEGMENTS:
            raise RemoteReadError("EWF/AFF4 file set missing or too large")
        return imageio.Aff4Image(blobs) if kind == "aff4" else imageio.EwfImage(blobs, kind)
    if kind not in SINGLE_FILE_KINDS:
        raise ValueError(f"unknown container kind {kind!r}")
    size = ch.stat(0)
    if size is None:
        raise RemoteReadError("container file missing")
    if kind == "encrypted-dmg":
        from analizator.imageio.encrypted_dmg import open_encrypted_dmg

        return open_encrypted_dmg(RemoteBlob(ch, 0, size), secret)
    cls = {"vdi": imageio.VdiImage, "hds": imageio.HdsImage,
           "dmg": imageio.DmgImage, "vmdk": imageio.VmdkImage, "qcow2": imageio.Qcow2Image,
           "vhd": imageio.VhdImage, "vhdx": imageio.VhdxImage, "sparseimage": imageio.SparseImage}[kind]
    return cls(RemoteBlob(ch, 0, size))


class Window:
    """Bytes [offset, offset + length) of `src`, addressed from 0 (one partition)."""

    def __init__(self, src: Any, offset: int, length: int) -> None:
        total = src.info().size
        if offset < 0 or length < 0 or offset + length > total:
            raise ValueError("partition window outside the decoded image")
        self._src, self._off, self._len = src, offset, length
        self._sector = src.info().sector_size

    def info(self) -> ImageInfo:
        return ImageInfo("<window>", self._len, "window", self._sector)

    def read_at(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0:
            raise ValueError("offset and size must be non-negative")
        size = min(size, max(0, self._len - offset))
        return self._src.read_at(self._off + offset, size) if size else b""

    def close(self) -> None:
        self._src.close()
