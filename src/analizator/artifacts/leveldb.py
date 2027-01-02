# FILE: src/analizator/artifacts/leveldb.py
"""LevelDB reader (T-054a): write-ahead logs (*.log) and tables (*.ldb, *.sst), Snappy blocks.

Every record is returned, also overwritten values and deletions (tombstones): the log keeps a
history that the live database no longer shows. `seq` orders versions of one key across files.
Input is untrusted: a malformed block raises LevelDBError for that block only.
Sources: google/leveldb doc/log_format.md, doc/table_format.md, db/write_batch.cc; Snappy format_description.txt.
"""
import struct
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from analizator.native_core import kernel

_decode_block_stream = kernel("decode_block_stream")
_level_varint = kernel("level_varint")


LOG_BLOCK = 32768
FULL, FIRST, MIDDLE, LAST = 1, 2, 3, 4
TABLE_MAGIC = 0xDB4775248B80FB57
MAX_BLOCK = 64 << 20
MAX_RECORDS = 5_000_000
Reader = Callable[[int, int], bytes]


class LevelDBError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class Record:
    key: bytes
    value: bytes | None  # None = deletion
    seq: int
    origin: str  # "log" or "table"
    offset: int  # batch offset in the log / block offset in the table

    @property
    def deleted(self) -> bool:
        return self.value is None


def varint(b: bytes, off: int) -> tuple[int, int]:
    if _level_varint and type(b) is bytes and 0 <= off <= len(b):
        try:
            return _level_varint(b, off)
        except ValueError as exc:
            raise LevelDBError(str(exc)) from exc
    v = shift = 0
    while True:
        if off >= len(b) or shift > 63:
            raise LevelDBError("truncated varint")
        c = b[off]
        off += 1
        v |= (c & 0x7F) << shift
        if c < 0x80:
            return v, off
        shift += 7


def snappy(b: bytes, limit: int = MAX_BLOCK) -> bytes:
    """Raw Snappy block (no framing)."""
    if _decode_block_stream and type(b) is bytes and 0 <= limit < 1 << 63:
        try:
            return _decode_block_stream(b, limit, False)
        except ValueError as exc:
            raise LevelDBError(str(exc)) from exc
    n, off = varint(b, 0)
    if n > limit:
        raise LevelDBError(f"snappy block of {n} bytes")
    out = bytearray()
    while off < len(b):
        tag = b[off]
        off += 1
        kind = tag & 3
        if kind == 0:
            ln = tag >> 2
            if ln >= 60:
                k = ln - 59
                ln = int.from_bytes(b[off:off + k], "little")
                off += k
            ln += 1
            if off + ln > len(b):
                raise LevelDBError("snappy literal past the block")
            out += b[off:off + ln]
            off += ln
            continue
        if kind == 1:
            ln, dist = 4 + (tag >> 2 & 7), (tag >> 5) << 8 | b[off] if off < len(b) else -1
            off += 1
        else:
            k = 2 if kind == 2 else 4
            ln, dist = (tag >> 2) + 1, int.from_bytes(b[off:off + k], "little")
            off += k
        if dist <= 0 or dist > len(out):
            raise LevelDBError("snappy copy before the start")
        start = len(out) - dist
        for i in range(ln):  # overlapping copies repeat the pattern
            out.append(out[start + i])
    if len(out) != n:
        raise LevelDBError(f"snappy length {len(out)} != {n}")
    return bytes(out)


def _batch(data: bytes, offset: int) -> Iterator[Record]:
    if len(data) < 12:
        raise LevelDBError("short write batch")
    seq, count = struct.unpack_from("<QI", data, 0)
    off = 12
    for i in range(count):
        if off >= len(data):
            raise LevelDBError(f"batch at {offset}: {count - i} records missing")
        tag = data[off]
        klen, off = varint(data, off + 1)
        key = data[off:off + klen]
        off += klen
        value = None
        if tag == 1:
            vlen, off = varint(data, off)
            value = data[off:off + vlen]
            off += vlen
        elif tag != 0:
            raise LevelDBError(f"batch at {offset}: record type {tag}")
        if off > len(data):
            raise LevelDBError(f"batch at {offset}: record past the batch")
        yield Record(bytes(key), None if value is None else bytes(value), seq + i, "log", offset)


def iter_log(read: Reader, size: int, errors: list[str]) -> Iterator[Record]:
    """Records of a LevelDB log; a fragment chain broken by a torn block is dropped and reported."""
    parts: list[bytes] = []
    start = 0
    for base in range(0, size, LOG_BLOCK):
        expected = min(LOG_BLOCK, size - base)
        block = read(base, expected)
        if len(block) != expected:
            errors.append(f"log block at {base}: short read ({len(block)}/{expected})")
        off = 0
        while off + 7 <= len(block):
            ln, typ = struct.unpack_from("<H", block, off + 4)[0], block[off + 6]
            if typ == 0 and ln == 0:
                break  # zero padding up to the block end (or preallocated tail)
            if off + 7 + ln > len(block) or typ not in (FULL, FIRST, MIDDLE, LAST):
                errors.append(f"log block at {base}: bad record at {off}")
                parts = []
                break
            frag = block[off + 7:off + 7 + ln]
            if typ in (FULL, FIRST):
                if parts:
                    errors.append(f"log at {start}: unfinished record dropped")
                parts, start = [frag], base + off
            elif parts:
                parts.append(frag)
            off += 7 + ln
            if typ in (FULL, LAST) and parts:
                try:
                    yield from _batch(b"".join(parts), start)
                except LevelDBError as exc:
                    errors.append(str(exc))
                parts = []

    if parts:
        errors.append(f"log at {start}: unfinished record at end of file")


def _handle(b: bytes, off: int) -> tuple[int, int, int]:
    o, off = varint(b, off)
    s, off = varint(b, off)
    return o, s, off


def _block(read: Reader, off: int, size: int) -> bytes:
    if size > MAX_BLOCK:
        raise LevelDBError(f"block of {size} bytes")
    raw = read(off, size + 5)
    if len(raw) < size + 5:
        raise LevelDBError(f"block at {off} past the file")
    kind = raw[size]
    if kind == 0:
        return raw[:size]
    if kind == 1:
        return snappy(raw[:size])
    if kind == 2:
        from compression import zstd

        return zstd.decompress(raw[:size])
    raise LevelDBError(f"block at {off}: compression {kind}")


def _entries(b: bytes) -> Iterator[tuple[bytes, bytes]]:
    if len(b) < 4:
        raise LevelDBError("short block")
    nrest = struct.unpack_from("<I", b, len(b) - 4)[0]
    end = len(b) - 4 - 4 * nrest
    if end < 0:
        raise LevelDBError("bad restart array")
    key, off = b"", 0
    while off < end:
        shared, off = varint(b, off)
        own, off = varint(b, off)
        vlen, off = varint(b, off)
        if shared > len(key) or off + own + vlen > end:
            raise LevelDBError("block entry past the block")
        key = key[:shared] + b[off:off + own]
        off += own
        yield key, b[off:off + vlen]
        off += vlen


def iter_table(read: Reader, size: int, errors: list[str]) -> Iterator[Record]:
    """Records of an SSTable in file order (internal key = user key + 8-byte seq/type tag)."""
    if size < 48:
        raise LevelDBError("file too short for a table footer")
    foot = read(size - 48, 48)
    if struct.unpack_from("<Q", foot, 40)[0] != TABLE_MAGIC:
        raise LevelDBError("no table magic")
    _, _, off = _handle(foot, 0)
    io, isz, _ = _handle(foot, off)
    for _, h in _entries(_block(read, io, isz)):
        bo, bsz, _ = _handle(h, 0)
        try:
            for ikey, value in _entries(_block(read, bo, bsz)):
                if len(ikey) < 8:
                    raise LevelDBError("internal key shorter than its tag")
                tag = struct.unpack_from("<Q", ikey, len(ikey) - 8)[0]
                yield Record(ikey[:-8], value if tag & 0xFF else None, tag >> 8, "table", bo)
        except LevelDBError as exc:
            errors.append(f"table block at {bo}: {exc}")


def iter_file(name: str, read: Reader, size: int, errors: list[str]) -> Iterator[Record]:
    low = name.lower()
    if low.endswith(".log"):
        yield from iter_log(read, size, errors)
    elif low.endswith((".ldb", ".sst")):
        yield from iter_table(read, size, errors)


def is_db_file(name: str) -> bool:
    base = name.rsplit("/", 1)[-1].lower()
    stem, _, ext = base.partition(".")
    return stem.isdigit() and ext in ("log", "ldb", "sst")


def latest(records: list[Record]) -> dict[bytes, Record]:
    """Newest version of each key (highest seq); deletions included, so callers can tell them apart."""
    out: dict[bytes, Record] = {}
    for r in records:
        cur = out.get(r.key)
        if cur is None or r.seq > cur.seq:
            out[r.key] = r
    return out
