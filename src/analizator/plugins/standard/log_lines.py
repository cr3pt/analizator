"""Bounded streaming of fixed-path server log candidates through the evidence reader."""
import bz2
import gzip
import io
import zlib
from collections.abc import Iterator
from typing import IO

from analizator.contracts.protocols import FileSystem
from analizator.contracts.types import FileEntry

READ_CHUNK = 1 << 20
MAX_INPUT = 256 << 20
MAX_OUTPUT = 512 << 20
MAX_LINE = 64 << 10
MAX_LINES = 500_000


class _EvidenceFile(io.RawIOBase):
    def __init__(self, fs: FileSystem, entry: FileEntry) -> None:
        super().__init__()
        self._fs = fs
        self._entry = entry
        self._offset = 0
        chunks = getattr(fs, "stream_chunks", None)
        self._chunks = iter(chunks(entry.path, entry.size, READ_CHUNK)) if callable(chunks) else None
        self._pending = memoryview(b"")

    def readable(self) -> bool:
        return True

    def readinto(self, target) -> int:
        if self.closed:
            raise ValueError("closed log reader")
        size = min(len(target), READ_CHUNK, self._entry.size - self._offset)
        if not size:
            return 0
        if self._chunks is not None:
            if not self._pending:
                data = next(self._chunks, b"")
                if not data or len(data) > min(READ_CHUNK, self._entry.size - self._offset):
                    raise OSError("invalid evidence stream chunk")
                self._pending = memoryview(data)
            size = min(size, len(self._pending))
            target[:size] = self._pending[:size]
            self._pending = self._pending[size:]
        else:
            data = self._fs.read(self._entry.path, self._offset, size)
            if len(data) != size:
                raise OSError("short evidence read")
            target[:size] = data
        self._offset += size
        return size

    def close(self) -> None:
        close = getattr(getattr(self, "_chunks", None), "close", None)
        try:
            if close is not None:
                close()
        finally:
            super().close()


class _WithPrefix(io.RawIOBase):
    """Return sniffed bytes to the same reader, including short underlying chunks."""
    def __init__(self, prefix: bytes, stream: IO[bytes]) -> None:
        super().__init__()
        self._prefix = memoryview(prefix)
        self._stream = stream

    def readable(self) -> bool:
        return True

    def readinto(self, target) -> int:
        if self._prefix:
            n = min(len(self._prefix), len(target))
            target[:n] = self._prefix[:n]
            self._prefix = self._prefix[n:]
            return n
        return self._stream.readinto(target)


def _physical_lines(stream: IO[bytes], path: str, errors: list[str]) -> Iterator[tuple[int, str]]:
    consumed = long_lines = 0
    for number in range(1, MAX_LINES + 1):
        block = stream.readline(MAX_LINE + 1)
        if not block:
            break
        consumed += len(block)
        if consumed > MAX_OUTPUT:
            errors.append(f"{path}: server log decompressed-byte limit reached")
            break
        if number == 1 and block.startswith((b"\xff\xfe", b"\xfe\xff", b"\0\0\xfe\xff")):
            errors.append(f"{path}: UTF-16/32 server logs are not supported")
            break
        if len(block) > MAX_LINE:
            long_lines += 1
            while block and not block.endswith(b"\n"):
                block = stream.readline(MAX_LINE + 1)
                consumed += len(block)
                if consumed > MAX_OUTPUT:
                    errors.append(f"{path}: server log decompressed-byte limit reached")
                    return
            continue
        yield number, block.rstrip(b"\r\n").decode("utf-8-sig" if number == 1 else "utf-8", errors="replace")
    else:
        if stream.read(1):
            errors.append(f"{path}: server log line-count limit reached")
    if long_lines:
        errors.append(f"{path}: skipped {long_lines} oversized server log lines")


def iter_lines(fs: FileSystem, entry: FileEntry, errors: list[str]) -> Iterator[tuple[int, str]]:
    """One file at a time: raw UTF-8/ASCII, gzip or bzip2. No host paths or temporary files."""
    if entry.kind != "file" or not entry.allocated or entry.size <= 0:
        return
    path = entry.path[:400]
    if entry.size > MAX_INPUT:
        errors.append(f"{path}: server log input-byte limit exceeded")
        return
    try:
        # The suffix is a path hint only. Use the actual prefix for gzip/bzip2,
        # then replay those bytes through the same stream (one evidence open).
        with io.BufferedReader(_EvidenceFile(fs, entry), buffer_size=READ_CHUNK) as source:
            head = source.read(3)
            with io.BufferedReader(_WithPrefix(head, source), buffer_size=READ_CHUNK) as replay:
                if head.startswith(b"\x1f\x8b"):
                    with gzip.GzipFile(fileobj=replay, mode="rb") as stream:
                        yield from _physical_lines(stream, path, errors)
                elif head == b"BZh":
                    with bz2.BZ2File(replay, mode="rb") as stream:
                        yield from _physical_lines(stream, path, errors)
                else:
                    yield from _physical_lines(replay, path, errors)
    except (OSError, EOFError, ValueError, zlib.error):
        # Record the failure without copying arbitrary exception text or any source bytes.
        errors.append(f"{path}: incomplete or unreadable server log")
