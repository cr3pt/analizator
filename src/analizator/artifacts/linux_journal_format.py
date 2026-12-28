# FILE: src/analizator/artifacts/linux_journal_format.py
"""systemd journal file reader (T-031b), per systemd's JOURNAL_FILE_FORMAT.

Objects are walked in file order from header_size (8-byte aligned, 16-byte object header),
so entries of a dirty or truncated (".journal~") file are still read up to the first broken
object. Supported: regular and compact layout, DATA payloads compressed with XZ, LZ4 or ZSTD.
Hostile input: every offset and size is bounded; decompressed fields are capped at MAX_FIELD.
"""
import lzma
import struct
from collections import OrderedDict
from collections.abc import Iterator
from dataclasses import dataclass, field

from analizator.artifacts.lz4block import LZ4Error, decode_block

SIGNATURE = b"LPKSHHRH"
OBJ_DATA, OBJ_ENTRY = 1, 3
COMPRESSED_XZ, COMPRESSED_LZ4, COMPRESSED_ZSTD = 1, 2, 4  # object flags
INCOMPAT_COMPACT = 16
KNOWN_INCOMPAT = 1 | 2 | 4 | 8 | 16
MAX_FIELD = 1 << 20
MAX_ENTRY_BYTES = 8 << 20
MAX_ITEMS = 4096
CACHE = 65536
CACHE_BYTES = 16 << 20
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


def header(data: bytes) -> Header:
    if len(data) < 208 or data[:8] != SIGNATURE:
        raise JournalError("not a systemd journal file")
    incompat, state = struct.unpack_from("<I", data, 12)[0], data[16]
    if incompat & ~KNOWN_INCOMPAT:
        raise JournalError(f"unsupported incompatible flags 0x{incompat:x}")
    hsize, arena = struct.unpack_from("<QQ", data, 88)
    tail, _, n_entries = struct.unpack_from("<QQQ", data, 136)
    if not 208 <= hsize <= len(data):
        raise JournalError(f"bad header size {hsize}")
    return Header(incompat, state, hsize, arena, tail, n_entries)


def _zstd(raw: bytes) -> bytes:
    from compression import zstd

    d = zstd.ZstdDecompressor()
    try:
        out = d.decompress(raw, max_length=MAX_FIELD)
    except zstd.ZstdError as exc:
        raise JournalError(f"zstd: {exc}") from exc
    if not d.eof:
        raise JournalError("zstd field larger than limit or truncated")
    return out


def _lz4(raw: bytes) -> bytes:
    if len(raw) < 8:
        raise JournalError("short lz4 field")
    size = struct.unpack_from("<Q", raw)[0]
    if size > MAX_FIELD:
        raise JournalError("lz4 field larger than limit")
    out = bytearray()
    try:
        decode_block(raw[8:], out, size)
    except LZ4Error as exc:
        raise JournalError(f"lz4: {exc}") from exc
    return bytes(out)


def _xz(raw: bytes) -> bytes:
    d = lzma.LZMADecompressor()
    out = d.decompress(raw, max_length=MAX_FIELD)
    if not d.eof:
        raise JournalError("xz field larger than limit or truncated")
    return out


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
    def __init__(self, data: bytes) -> None:
        self.data, self.h = data, header(data)
        self._cache: OrderedDict[int, tuple[str, bytes]] = OrderedDict()
        self._cache_bytes = 0
        self.errors: list[str] = []
        self.suppressed_errors = 0

    def _warn(self, text: str) -> None:
        if len(self.errors) < MAX_WARNINGS:
            self.errors.append(text)
        else:
            self.suppressed_errors += 1

    def _obj(self, off: int) -> tuple[int, int, int]:
        """(type, flags, size) of the object at `off`, validated against the file bounds."""
        if off % 8 or off < self.h.header_size or off + 16 > len(self.data):
            raise JournalError(f"bad object offset {off}")
        otype, flags = self.data[off], self.data[off + 1]
        size = struct.unpack_from("<Q", self.data, off + 8)[0]
        if size < 16 or off + size > len(self.data):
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
        # No supported decoded field exceeds MAX_FIELD. Avoid an unnecessary
        # large copy of an uncompressed field or a malformed compressed object.
        compressed = flags & (COMPRESSED_XZ | COMPRESSED_LZ4 | COMPRESSED_ZSTD)
        payload_limit = MAX_FIELD + (64 << 10) if compressed else MAX_FIELD
        if compressed and size - start > payload_limit:
            raise JournalError(f"compressed DATA object {off} exceeds input limit")
        if not compressed and size - start > MAX_FIELD:
            self._warn(f"DATA object {off} truncated to field limit")
        payload = decompress(flags, self.data[off + start:off + min(size, start + payload_limit)])
        name, sep, value = payload.partition(b"=")
        if not sep or not name:
            raise JournalError(f"DATA object {off} has no field name")
        res = name[:64].decode("ascii", "replace"), value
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
        seq, rt, mono = struct.unpack_from("<QQQ", self.data, off + 16)
        e = Entry(seq, rt, mono, self.data[off + 40:off + 56].hex())
        step = 4 if self.h.compact else 16
        field_bytes = 0
        for i in range(off + 64, off + min(size, 64 + MAX_ITEMS * step) - step + 1, step):
            item = struct.unpack_from("<I" if self.h.compact else "<Q", self.data, i)[0]
            try:
                name, value = self.field(item)
            except JournalError as exc:
                self._warn(str(exc))
                continue
            if name in e.fields:
                continue
            field_bytes += len(name) + len(value)
            if field_bytes > MAX_ENTRY_BYTES:
                self._warn(f"ENTRY at {off} truncated to byte limit")
                break
            e.fields[name] = value
        return e

    def entries(self) -> Iterator[Entry]:
        off = self.h.header_size
        end = min(len(self.data), self.h.tail_object_offset + 1 if self.h.tail_object_offset else len(self.data))
        while off < end:
            try:
                otype, _, size = self._obj(off)
            except JournalError as exc:
                if any(self.data[off:off + 16]):
                    self._warn(f"stopped: {exc}")
                return
            if otype == 0:
                return
            if otype == OBJ_ENTRY:
                yield self._entry(off, size)
            off += (size + 7) & ~7
