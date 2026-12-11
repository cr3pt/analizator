# FILE: src/analizator/imageio/dmg.py
"""Read-only Apple UDIF disk images (.dmg, T-008b1), parsed without hdiutil or mounting.

Layout: 512-byte "koly" trailer (big-endian) at the end -> XML plist (resource-fork/blkx) whose
"Data" items are "mish" tables; each table maps sectors to chunks in the data fork:
zero/ignore (0x0, 0x2), raw (0x1), ADC (0x80000004), zlib (0x80000005), bzip2 (0x80000006),
LZMA (0x80000008) and LZFSE (0x80000007, needs the optional pyliblzfse: extra "dmg"). Every chunk
is decompressed with a size cap equal to its declared sector count, so a hostile image cannot
inflate memory; LZFSE block headers are checked against the cap before the C decoder runs.
"""
import bisect
import bz2
import lzma
import os
import plistlib
import struct
import threading
import zlib
from collections import OrderedDict
from dataclasses import dataclass

from analizator.contracts.types import ImageInfo

KOLY = b"koly"
SECTOR = 512
MAX_CHUNK = 64 << 20
MAX_XML = 64 << 20
ZERO, RAW, IGNORE, ADC, ZLIB, BZIP2, LZFSE, LZMA = 0, 1, 2, 0x80000004, 0x80000005, 0x80000006, 0x80000007, 0x80000008
COMMENT, END = 0x7FFFFFFE, 0xFFFFFFFF
_FLAGS = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)


class DmgError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class Run:
    start: int  # first sector on the virtual disk
    count: int
    kind: int
    offset: int  # absolute offset of the compressed data in the file
    length: int


def adc_decompress(src: bytes, limit: int) -> bytes:
    out = bytearray()
    p = 0
    while p < len(src) and len(out) < limit:
        b = src[p]
        if b & 0x80:
            n = (b & 0x7F) + 1
            out += src[p + 1:p + 1 + n]
            p += 1 + n
            continue
        if b & 0x40:
            if p + 3 > len(src):
                raise DmgError("truncated ADC code")
            n, dist = (b & 0x3F) + 4, (src[p + 1] << 8 | src[p + 2]) + 1
            p += 3
        else:
            if p + 2 > len(src):
                raise DmgError("truncated ADC code")
            n, dist = ((b & 0x3C) >> 2) + 3, ((b & 0x3) << 8 | src[p + 1]) + 1
            p += 2
        if dist > len(out):
            raise DmgError("ADC offset out of range")
        for _ in range(n):
            out.append(out[-dist])
    return bytes(out[:limit])


def parse_mish(data: bytes, data_fork: int) -> list[Run]:
    if data[:4] != b"mish" or len(data) < 204:
        raise DmgError("bad mish table")
    first, _count, base = struct.unpack_from(">QQQ", data, 8)
    (n,) = struct.unpack_from(">I", data, 200)
    if len(data) < 204 + 40 * n:
        raise DmgError("truncated mish table")
    runs = []
    for i in range(n):
        kind, _c, sec, cnt, off, ln = struct.unpack_from(">IIQQQQ", data, 204 + 40 * i)
        if kind == END:
            break
        if kind == COMMENT or cnt == 0:
            continue
        if cnt * SECTOR > MAX_CHUNK:
            raise DmgError(f"chunk of {cnt} sectors exceeds limit")
        runs.append(Run(first + sec, cnt, kind, data_fork + base + off, ln))
    return runs


def _decode(kind: int, comp: bytes, size: int) -> bytes:
    if kind in (ZERO, IGNORE):
        return bytes(size)
    if kind == RAW:
        if len(comp) < size:
            raise DmgError("truncated raw chunk")
        return comp[:size]
    if kind == ZLIB:
        d = zlib.decompressobj()
        out = d.decompress(comp, size)
    elif kind == BZIP2:
        out = bz2.BZ2Decompressor().decompress(comp, size)
    elif kind == LZMA:
        out = lzma.LZMADecompressor().decompress(comp, size)
    elif kind == ADC:
        out = adc_decompress(comp, size)
    elif kind == LZFSE:
        out = _lzfse(comp, size)
    else:
        raise DmgError(f"unknown chunk type {kind:#x}")
    if len(out) != size:
        raise DmgError("chunk decompressed to the wrong size")
    return out


def lzfse_raw_size(comp: bytes) -> int:
    """Sum of n_raw_bytes over the blocks of an LZFSE stream (bvx2, bvxn, bvx-, bvx$)."""
    pos = total = 0
    while pos + 4 <= len(comp):
        magic = comp[pos:pos + 4]
        if magic == b"bvx$":
            return total
        if pos + 12 > len(comp):
            break
        n_raw, n2 = struct.unpack_from("<II", comp, pos + 4)
        if magic == b"bvx-":
            step = 8 + n_raw
        elif magic == b"bvxn":
            step = 12 + n2
        elif magic == b"bvx2" and pos + 32 <= len(comp):
            v0, v1, v2 = struct.unpack_from("<QQQ", comp, pos + 8)
            header = v2 & 0xFFFFFFFF
            if header < 32:  # a zero header size would never advance: endless loop
                raise DmgError("bad LZFSE v2 block header size")
            step = header + ((v0 >> 20) & 0xFFFFF) + ((v1 >> 40) & 0xFFFFF)
        else:
            raise DmgError(f"unsupported LZFSE block {magic!r}")
        total += n_raw
        pos += step
    raise DmgError("truncated LZFSE stream")


def _lzfse(comp: bytes, size: int) -> bytes:
    if lzfse_raw_size(comp) != size:
        raise DmgError("LZFSE stream size does not match the chunk")
    try:
        import liblzfse
    except ImportError as exc:
        raise DmgError("LZFSE-compressed DMG (ULFO) needs pyliblzfse: pip install 'analizator[dmg]'") from exc
    try:
        return bytes(liblzfse.decompress(comp))
    except Exception as exc:  # the binding raises a plain error type on corrupt input
        raise DmgError(f"LZFSE decode failed: {exc}") from exc


class DmgImage:
    def __init__(self, path: str, cache_chunks: int = 8) -> None:
        self._path = path
        self._fd: int | None = os.open(path, _FLAGS)
        self._lock = threading.Lock()
        self._cache: OrderedDict[int, bytes] = OrderedDict()
        self._cap = cache_chunks
        try:
            self._runs = self._load()
        except Exception:
            self.close()
            raise
        self._starts = [r.start for r in self._runs]
        last = self._runs[-1] if self._runs else None
        self._size = (last.start + last.count) * SECTOR if last else 0

    def _pread(self, offset: int, size: int) -> bytes:
        assert self._fd is not None
        return os.pread(self._fd, size, offset)

    def _load(self) -> list[Run]:
        end = os.fstat(self._fd).st_size if self._fd is not None else 0
        koly = self._pread(end - SECTOR, SECTOR) if end >= SECTOR else b""
        if koly[:4] != KOLY:
            raise DmgError("no UDIF trailer (koly)")
        (data_fork,) = struct.unpack_from(">Q", koly, 24)
        xml_off, xml_len = struct.unpack_from(">QQ", koly, 216)
        if not 0 < xml_len <= MAX_XML or xml_off + xml_len > end:
            raise DmgError("UDIF without a usable XML plist")
        try:
            plist = plistlib.loads(self._pread(xml_off, xml_len))
            blkx = plist["resource-fork"]["blkx"]
        except (plistlib.InvalidFileException, KeyError, TypeError, ValueError) as exc:
            raise DmgError(f"bad UDIF plist: {exc}") from exc
        runs = sorted((r for b in blkx for r in parse_mish(bytes(b.get("Data", b"")), data_fork)),
                      key=lambda r: r.start)
        for a, b in zip(runs, runs[1:], strict=False):
            if a.start + a.count > b.start:
                raise DmgError("overlapping chunks")
        return runs

    def info(self) -> ImageInfo:
        return ImageInfo(self._path, self._size, "dmg", SECTOR)

    def _chunk(self, i: int) -> bytes:
        if i in self._cache:
            self._cache.move_to_end(i)
            return self._cache[i]
        r = self._runs[i]
        comp = b"" if r.kind in (ZERO, IGNORE) else self._pread(r.offset, min(r.length, MAX_CHUNK + 4096))
        data = _decode(r.kind, comp, r.count * SECTOR)
        with self._lock:
            self._cache[i] = data
            if len(self._cache) > self._cap:
                self._cache.popitem(last=False)
        return data

    def read_at(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0:
            raise ValueError("offset and size must be non-negative")
        if self._fd is None:
            raise ValueError("image is closed")
        end = min(offset + size, self._size)
        parts: list[bytes] = []
        while offset < end:
            i = bisect.bisect_right(self._starts, offset // SECTOR) - 1
            r = self._runs[i] if i >= 0 else None
            if r is None or offset >= (r.start + r.count) * SECTOR:  # gap between tables: zeros
                nxt = self._starts[i + 1] * SECTOR if i + 1 < len(self._starts) else end
                n = min(nxt, end) - offset
                parts.append(bytes(n))
            else:
                rel = offset - r.start * SECTOR
                n = min(r.count * SECTOR - rel, end - offset)
                parts.append(self._chunk(i)[rel:rel + n])
            offset += n
        return b"".join(parts)

    def close(self) -> None:
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None
        self._cache.clear()

    def __enter__(self) -> DmgImage:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
