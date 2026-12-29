"""Bounded streaming of read-only Unix logs, including concatenated gzip/bzip2 members."""
import bz2
import zlib
from collections.abc import Iterator
from typing import TYPE_CHECKING

from analizator.detect.hashlist import file_chunks

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem
    from analizator.contracts.types import FileEntry

BLOCK = 64 << 10
# An individual text line must fit a bounded parser/IPC record. Skip only that
# line, reporting the exact source line number, not the remainder of the log.
MAX_LINE = 512 << 10


def blocks(fs: FileSystem, entry: FileEntry, *, force_gzip: bool = False) -> Iterator[bytes]:
    raw = file_chunks(fs, entry)
    gz = force_gzip or entry.path.endswith(".gz")
    if not gz and not entry.path.endswith(".bz2"):
        yield from raw
        return
    decoder = None
    finished = False
    for incoming in raw:
        while incoming:
            if decoder is None:
                # The gzip format permits zero padding after a complete member.
                if gz and finished:
                    incoming = incoming.lstrip(b"\0")
                    if not incoming:
                        break
                decoder = zlib.decompressobj(31) if gz else bz2.BZ2Decompressor()
            if isinstance(decoder, bz2.BZ2Decompressor):
                data = decoder.decompress(incoming, BLOCK)
                while not decoder.eof and not decoder.needs_input:
                    if data:
                        yield data
                    data = decoder.decompress(b"", BLOCK)
                incoming = decoder.unused_data if decoder.eof else b""
            else:
                data = decoder.decompress(incoming, BLOCK)
                incoming = decoder.unused_data if decoder.eof else decoder.unconsumed_tail
            if data:
                yield data
            if decoder.eof:
                decoder = None
                finished = True
    if decoder is not None or not finished:
        raise OSError("incomplete compressed log member")


def lines(fs: FileSystem, entry: FileEntry, errors: list[str] | None = None) -> Iterator[str]:
    pending = bytearray()
    line_no = 1
    dropping = False
    for block in blocks(fs, entry):
        start = 0
        while start < len(block):
            end = block.find(b"\n", start)
            stop = end if end >= 0 else len(block)
            if not dropping:
                if len(pending) + stop - start > MAX_LINE:
                    dropping = True
                    pending.clear()
                    if errors is not None:
                        errors.append(f"{entry.path}: line {line_no} exceeds {MAX_LINE} bytes; line not checked")
                else:
                    pending.extend(block[start:stop])
            if end < 0:
                break
            if not dropping:
                yield pending.rstrip(b"\r").decode("utf-8", "backslashreplace")
            pending.clear()
            dropping = False
            line_no += 1
            start = end + 1
    if pending and not dropping:
        yield pending.rstrip(b"\r").decode("utf-8", "backslashreplace")


def fixed_records(fs: FileSystem, entry: FileEntry, record_size: int) -> Iterator[tuple[int, bytes]]:
    pending = b""
    offset = 0
    for block in blocks(fs, entry):
        data = pending + block
        stop = len(data) // record_size * record_size
        for start in range(0, stop, record_size):
            yield offset + start, data[start:start + record_size]
        pending = data[stop:]
        offset += stop
    if pending:
        raise OSError(f"incomplete record at decoded byte {offset} ({len(pending)} bytes)")
