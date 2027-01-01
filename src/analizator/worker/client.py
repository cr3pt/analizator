"""Worker-side IPC helpers (SPEC 4.5, T-012f): talk to the parent and read evidence through it.

Runs INSIDE the sandboxed worker. The worker never sees the evidence path: RemoteImage turns
ImageSource.read_at into ReadRequest messages answered by the parent's EvidenceReadHandler.
"""
from collections import OrderedDict
from dataclasses import replace
from io import BytesIO
from typing import Any, BinaryIO

from analizator.contracts.types import Artifact, FileEntry, ImageInfo
from analizator.ipc.frames import read_reply, write_frame
from analizator.ipc.messages import (
    MAX_READ,
    MAX_STR,
    TIME_FIELDS,
    ArtifactMsg,
    CachedSha256,
    CachedSha256Result,
    Done,
    EntryMsg,
    ErrorMsg,
    Hello,
    ReadRequest,
    ReadResult,
    Stat,
    StatResult,
    encode,
)
from analizator.native_core import kernel

_join_blocks = kernel("join_blocks")
MAX_ERRORS = 1000


class RemoteReadError(OSError):
    """The parent refused or failed a read (the reason stays with the parent)."""


class Channel:
    stream_results = False

    def __init__(self, inp: BinaryIO, out: BinaryIO) -> None:
        self._inp, self._out, self._next_id = inp, out, 1
        self.sent = 0
        self.errors_sent = 0
        self.errors_suppressed = 0

    def _send(self, msg: Hello | ReadRequest | Stat | CachedSha256 | ErrorMsg | ArtifactMsg | EntryMsg | Done) -> None:
        write_frame(self._out, encode(msg), results=self.stream_results)
        self._out.flush()

    def hello(self, module: str, version: str) -> None:
        self._send(Hello(module, version))

    def _ask(self, msg: ReadRequest | Stat | CachedSha256) -> ReadResult | StatResult | CachedSha256Result:
        self._send(msg)
        reply = read_reply(self._inp, msg.id if isinstance(msg, ReadRequest) else None)
        if reply is None:
            raise RemoteReadError("parent closed the channel")
        if isinstance(reply, ErrorMsg):
            raise RemoteReadError(reply.message)
        want = {ReadRequest: ReadResult, Stat: StatResult, CachedSha256: CachedSha256Result}[type(msg)]
        if not isinstance(reply, want) or reply.id != msg.id:
            raise RemoteReadError("unexpected reply")
        return reply

    def _id(self) -> int:
        ident, self._next_id = self._next_id, self._next_id + 1
        return ident

    def read(self, offset: int, length: int, file: int = 0) -> bytes:
        reply = self._ask(ReadRequest(self._id(), offset, length, file))
        assert isinstance(reply, ReadResult)
        if len(reply.data) > length:
            raise RemoteReadError("parent returned more than requested")
        return reply.data

    def stat(self, file: int) -> int | None:
        """Size of evidence file `file`, None when it does not exist (T-037b)."""
        reply = self._ask(Stat(self._id(), file))
        assert isinstance(reply, StatResult)
        return reply.size

    def cached_sha256(self, identity: str) -> str | None:
        reply = self._ask(CachedSha256(self._id(), identity))
        assert isinstance(reply, CachedSha256Result)
        return reply.sha256

    def artifact(self, art: Artifact) -> None:
        normalized = art.normalized_time()
        if normalized is not art:
            self.error(f"{art.module}/{art.kind} {art.source_path[:200]}: invalid timestamp_ns, "
                       "kept as undated with original value in metadata")
        self._send(ArtifactMsg(normalized))
        self.sent += 1

    def entry(self, e: FileEntry) -> None:
        if not self.stream_results and len(e.path) > MAX_STR:
            self.error(f"path too long, skipped: {e.path[:200]}...")
            return
        invalid = [key for key in TIME_FIELDS if (v := getattr(e, key)) is not None
                   and (type(v) is not int or not -(1 << 63) <= v < 1 << 63)]
        if invalid:
            self.error(f"{e.path[:200]}: invalid time fields {', '.join(invalid)}")
            cleared: dict[str, Any] = dict.fromkeys(invalid)
            e = replace(e, **cleared)
        self._send(EntryMsg(e))
        self.sent += 1

    def error(self, message: str) -> None:
        if not self.stream_results and self.errors_sent >= MAX_ERRORS:
            self.errors_suppressed += 1
            return
        self.errors_sent += 1
        self._send(ErrorMsg(None, message if self.stream_results else message[:MAX_STR]))

    def done(self) -> None:
        if self.errors_suppressed:
            self._send(ErrorMsg(None, f"{self.errors_suppressed} further errors suppressed by MAX_ERRORS"))
        self._send(Done(self.sent))


class RemoteImage:
    """ImageSource whose bytes come from the parent, in chunks of at most MAX_READ.

    Reads smaller than `window` are served from an LRU cache of aligned windows: TSK issues
    many small, repeated metadata reads and every miss costs one IPC round trip (T-022).
    """

    def __init__(self, channel: Channel, size: int, sector_size: int = 512,
                 window: int = 256 << 10, cache_windows: int = 128) -> None:
        if not 0 < window <= MAX_READ:
            raise ValueError("window must be in (0, MAX_READ]")
        self._ch, self._size, self._sector = channel, size, sector_size
        self._window, self._cap = window, cache_windows
        self._cache: OrderedDict[int, bytes] = OrderedDict()

    def info(self) -> ImageInfo:
        return ImageInfo("<ipc>", self._size, "ipc", self._sector)

    def read_at(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0:
            raise ValueError("offset and size must be non-negative")
        end = min(offset + size, self._size)
        if offset >= end:
            return b""
        if end - offset >= self._window or self._cap <= 0:
            return self._direct(offset, end)
        w = self._window
        start = offset - offset % w
        first = self._win(start)
        if end <= start + w:
            return first[offset - start:end - start]
        # A cached request is shorter than one window, so at most two
        # windows are involved. Hold the first across a possible eviction.
        second = self._win(start + w)
        tail = end - start - w
        if _join_blocks and end - offset >= 16384:
            return _join_blocks([(first, offset - start, w), (second, 0, tail)])
        return first[offset - start:] + second[:tail]

    def _win(self, start: int) -> bytes:
        data = self._cache.get(start)
        if data is not None:
            self._cache.move_to_end(start)
            return data
        data = self._direct(start, min(start + self._window, self._size))
        self._cache[start] = data
        if len(self._cache) > self._cap:
            self._cache.popitem(last=False)
        return data

    def _direct(self, offset: int, end: int) -> bytes:
        # Grow only from checked replies. Never reserve a caller-supplied size.
        out = None
        while offset < end:
            n = min(MAX_READ, end - offset)
            data = self._ch.read(offset, n)
            if len(data) != n:
                raise RemoteReadError(f"short read at {offset}")
            offset += n
            if out is None:
                if offset == end:
                    return data
                out = BytesIO()
            out.write(data)
            del data
        return out.getvalue() if out is not None else b""

    def close(self) -> None:
        self._cache.clear()
