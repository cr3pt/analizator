# FILE: src/analizator/artifacts/linux_journal_format.py
"""systemd journal file reader (T-031b), per systemd's JOURNAL_FILE_FORMAT.

Objects are walked in file order from header_size (8-byte aligned, 16-byte object header),
so entries of a dirty or truncated (".journal~") file are still read up to the first broken
object. Supported: regular and compact layout, DATA payloads compressed with XZ, LZ4 or ZSTD.
Validate object extents before reading. Cache budgets only control reuse, never coverage.
"""
import lzma
import struct
from collections import OrderedDict
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any

from analizator.artifacts.lz4block import LZ4Error, decode_block
from analizator.native_core import kernel

_journal_offsets = kernel("journal_offsets")


SIGNATURE = b"LPKSHHRH"
OBJ_DATA, OBJ_ENTRY = 1, 3
COMPRESSED_XZ, COMPRESSED_LZ4, COMPRESSED_ZSTD = 1, 2, 4  # object flags
INCOMPAT_COMPACT = 16
KNOWN_INCOMPAT = 1 | 2 | 4 | 8 | 16
CACHE = 65536
CACHE_BYTES = 16 << 20
READ_BLOCK = 1 << 20
READ_CACHE = 4
MAX_WARNINGS = 20


class JournalError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class Header:
    incompatible: int
    state: int
    header_size: int
    arena_size: int
    tail_object_offset: int
    n_entries: int

    @property
    def compact(self) -> bool:
        return bool(self.incompatible & INCOMPAT_COMPACT)


@dataclass(slots=True)
class Entry:
    seqnum: int
    realtime_us: int
    monotonic_us: int
    boot_id: str
    fields: dict[str, bytes] = field(default_factory=dict)


def header(data: bytes, file_size: int | None = None) -> Header:
    if len(data) < 208 or data[:8] != SIGNATURE:
        raise JournalError("not a systemd journal file")
    incompat, state = struct.unpack_from("<I", data, 12)[0], data[16]
    if incompat & ~KNOWN_INCOMPAT:
        raise JournalError(f"unsupported incompatible flags 0x{incompat:x}")
    hsize, arena = struct.unpack_from("<QQ", data, 88)
    tail, _, n_entries = struct.unpack_from("<QQQ", data, 136)
    if not 208 <= hsize <= (len(data) if file_size is None else file_size):
        raise JournalError(f"bad header size {hsize}")
    return Header(incompat, state, hsize, arena, tail, n_entries)


def _inflate(decoder: Any, raw: bytes, codec: str) -> bytes:
    """Bound each expansion step independently of the size advertised by the evidence."""
    chunk = decoder.decompress(raw, max_length=READ_BLOCK)
    if decoder.eof:
        return chunk
    out = bytearray(chunk)
    while not decoder.eof:
        if decoder.needs_input:
            raise JournalError(f"{codec} field truncated")
        out.extend(decoder.decompress(b"", max_length=READ_BLOCK))
    return bytes(out)


def _zstd(raw: bytes) -> bytes:
    from compression import zstd

    d = zstd.ZstdDecompressor()
    try:
        return _inflate(d, raw, "zstd")
    except zstd.ZstdError as exc:
        raise JournalError(f"zstd: {exc}") from exc


def _lz4(raw: bytes) -> bytes:
    if len(raw) < 8:
        raise JournalError("short lz4 field")
    size = struct.unpack_from("<Q", raw)[0]
    out = bytearray()
    try:
        decode_block(raw[8:], out, size)
    except LZ4Error as exc:
        raise JournalError(f"lz4: {exc}") from exc
    return bytes(out)


def _xz(raw: bytes) -> bytes:
    return _inflate(lzma.LZMADecompressor(), raw, "xz")


def decompress(flags: int, raw: bytes) -> bytes:
    try:
        if flags & COMPRESSED_ZSTD:
            return _zstd(raw)
        if flags & COMPRESSED_LZ4:
            return _lz4(raw)
        if flags & COMPRESSED_XZ:
            return _xz(raw)
    except (lzma.LZMAError, ValueError, MemoryError) as exc:
        raise JournalError(f"cannot decompress field: {exc}") from exc
    return raw


class Journal:
    def __init__(self, data: bytes | Callable[[int, int], bytes], size: int | None = None) -> None:
        self._data = data
        self.size = len(data) if isinstance(data, bytes) else size or 0
        self._blocks: OrderedDict[int, bytes] = OrderedDict()
        self.h = header(self._read(0, min(self.size, 208)), self.size)
        self._cache: OrderedDict[int, tuple[str, bytes]] = OrderedDict()
        self._cache_bytes = 0
        self.errors: list[str] = []
        self.suppressed_errors = 0

    def _read(self, off: int, n: int) -> bytes:
        if off < 0 or n < 0 or off + n > self.size:
            raise JournalError(f"journal read outside the file at byte {off}")
        if isinstance(self._data, bytes):
            return self._data[off:off + n]
        chunks = []
        end = off + n
        while off < end:
            base = off - off % READ_BLOCK
            hit = self._blocks.get(base)
            if hit is None:
                expected = min(READ_BLOCK, self.size - base)
                hit = self._data(base, expected)
                if len(hit) != expected:
                    raise JournalError(f"short journal read at byte {base}: {len(hit)} of {expected}")
                self._blocks[base] = hit
                if len(self._blocks) > READ_CACHE:
                    self._blocks.popitem(last=False)
            else:
                self._blocks.move_to_end(base)
            stop = min(end, base + len(hit))
            chunks.append(hit[off - base:stop - base])
            off = stop
        return b"".join(chunks)

    def _warn(self, text: str) -> None:
        if len(self.errors) < MAX_WARNINGS:
            self.errors.append(text)
        else:
            self.suppressed_errors += 1

    def _obj(self, off: int) -> tuple[int, int, int]:
        """(type, flags, size) of the object at `off`, validated against the file bounds."""
        if off % 8 or off < self.h.header_size or off + 16 > self.size:
            raise JournalError(f"bad object offset {off}")
        raw = self._read(off, 16)
        otype, flags = raw[0], raw[1]
        size = struct.unpack_from("<Q", raw, 8)[0]
        if size < 16 or off + size > self.size:
            raise JournalError(f"bad object size {size} at {off}")
        return otype, flags, size

    def field(self, off: int) -> tuple[str, bytes]:
        hit = self._cache.get(off)
        if hit is not None:
            self._cache.move_to_end(off)
            return hit
        otype, flags, size = self._obj(off)
        start = 72 if self.h.compact else 64
        if otype != OBJ_DATA or size < start:
            raise JournalError(f"entry item {off} is not a DATA object")
        payload = decompress(flags, self._read(off + start, size - start))
        name, sep, value = payload.partition(b"=")
        if not sep or not name:
            raise JournalError(f"DATA object {off} has no field name")
        res = name.decode("ascii", "replace"), value
        cost = len(res[0]) + len(value)
        if cost <= CACHE_BYTES:
            self._cache[off] = res
            self._cache_bytes += cost
            while self._cache and (len(self._cache) > CACHE or self._cache_bytes > CACHE_BYTES):
                _, (old_name, old_value) = self._cache.popitem(last=False)
                self._cache_bytes -= len(old_name) + len(old_value)
        return res

    def _entry(self, off: int, size: int) -> Entry:
        if size < 64:
            raise JournalError(f"short ENTRY at {off}")
        step = 4 if self.h.compact else 16
        raw = self._read(off + 16, 48)
        seq, rt, mono = struct.unpack_from("<QQQ", raw, 0)
        e = Entry(seq, rt, mono, raw[24:40].hex())
        end = off + size
        if (size - 64) % step:
            self._warn(f"ENTRY at byte {off}: incomplete final item")
        fmt = "<I" if self.h.compact else "<Q8x"
        for pos in range(off + 64, end, READ_BLOCK):
            length = min(end - pos, READ_BLOCK)
            block = self._read(pos, length - length % step)
            items = (_journal_offsets(block, self.h.compact) if _journal_offsets and type(block) is bytes
                     else (row[0] for row in struct.iter_unpack(fmt, block)))
            for item in items:
                try:
                    name, value = self.field(item)
                except (JournalError, OSError) as exc:
                    self._warn(f"ENTRY at byte {off}, DATA at byte {item}: {exc}")
                    continue
                if name in e.fields and e.fields[name] != value:
                    self._warn(f"ENTRY at byte {off}: repeated field at DATA {item}, only first value retained")
                e.fields.setdefault(name, value)
        return e

    def entries(self) -> Iterator[Entry]:
        off = self.h.header_size
        end = min(self.size, self.h.tail_object_offset + 1 if self.h.tail_object_offset else self.size)
        while off < end:
            try:
                otype, _, size = self._obj(off)
            except JournalError as exc:
                self._warn(f"stopped at byte {off}: {exc}")
                return
            if otype == 0:
                if self.h.tail_object_offset >= off:
                    self._warn(f"unused object at byte {off} before declared journal end")
                return
            if otype == OBJ_ENTRY:
                try:
                    yield self._entry(off, size)
                except (JournalError, OSError) as exc:
                    self._warn(f"ENTRY at byte {off}: {exc}")
            off += (size + 7) & ~7
