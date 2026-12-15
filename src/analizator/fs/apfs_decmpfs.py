# FILE: src/analizator/fs/apfs_decmpfs.py
"""Transparent file compression of APFS/HFS+ (com.apple.decmpfs xattr, T-010d2).

Types: 1/9 raw in xattr, 3 zlib in xattr, 4 zlib in resource fork, 7/8 LZVN, 10 raw in resource
fork, 11/12 LZFSE. LZVN and LZFSE need pyliblzfse (extra "dmg"). Resource-fork data is decoded
per 64 KiB chunk, only the chunks a read touches. Every size is capped (hostile input).
"""
import struct
import zlib
from collections.abc import Callable

UF_COMPRESSED = 0x20
MAGIC = 0x636D7066  # 'fpmc'
CHUNK = 65536
MAX_FILE = 1 << 40
MAX_CHUNKS = MAX_FILE // CHUNK
ATTR_TYPES, RSRC_TYPES = {1, 3, 7, 9, 11}, {4, 8, 10, 12}

ReadRsrc = Callable[[int, int], bytes]


class DecmpfsError(Exception):
    pass


def _header(attr: bytes) -> tuple[int, int]:
    if len(attr) < 16:
        raise DecmpfsError("decmpfs header too short")
    magic, ctype, size = struct.unpack_from("<IIQ", attr)
    if magic != MAGIC or size > MAX_FILE:
        raise DecmpfsError("bad decmpfs header")
    return ctype, size


def decmpfs_size(attr: bytes) -> int:
    return _header(attr)[1]


def _lzfse(data: bytes, raw_size: int, lzvn: bool) -> bytes:
    try:
        import liblzfse
    except ImportError as exc:
        raise DecmpfsError("LZVN/LZFSE-compressed file needs pyliblzfse: pip install 'analizator[dmg]'") from exc
    if lzvn:  # bare LZVN stream: wrap in an lzfse 'bvxn' block so the library decodes it
        data = b"bvxn" + struct.pack("<II", raw_size, len(data)) + data + b"bvx$"
    try:
        out = bytes(liblzfse.decompress(data))
    except Exception as exc:  # noqa: BLE001 - the binding raises its own error type
        raise DecmpfsError(f"LZFSE/LZVN data: {exc}") from exc
    return out[:raw_size]


def _chunk(ctype: int, data: bytes, raw_size: int) -> bytes:
    if ctype in (1, 9, 10):
        return data[:raw_size]
    if ctype in (3, 4):
        if data[:1] and data[0] & 0x0F == 0x0F:
            return data[1:1 + raw_size]
        try:
            d = zlib.decompressobj()
            return d.decompress(data, raw_size)
        except zlib.error as exc:
            raise DecmpfsError(f"zlib data: {exc}") from exc
    if ctype in (7, 8):
        if data[:1] == b"\x06":
            return data[1:1 + raw_size]
        return _lzfse(data, raw_size, True)
    if ctype in (11, 12):
        if data[:1] == b"\xff":
            return data[1:1 + raw_size]
        return _lzfse(data, raw_size, False)
    raise DecmpfsError(f"unsupported decmpfs type {ctype}")


def _rsrc_table(ctype: int, rsrc: ReadRsrc, size: int) -> list[tuple[int, int]]:
    """(offset, length) in the resource fork of each 64 KiB chunk."""
    nchunks = (size + CHUNK - 1) // CHUNK
    if nchunks > MAX_CHUNKS:
        raise DecmpfsError("too many chunks")
    if ctype == 4:  # resource-fork layout: big-endian header, little-endian block table
        hdr = rsrc(0, 16)
        if len(hdr) < 16:
            raise DecmpfsError("resource fork too short")
        data_off, = struct.unpack_from(">I", hdr)
        tab = rsrc(data_off + 4, 4 + 8 * nchunks)
        if len(tab) < 4 + 8 * nchunks or struct.unpack_from("<I", tab)[0] != nchunks:
            raise DecmpfsError("bad zlib block table")
        base = data_off + 4
        return [(base + o, n) for o, n in struct.iter_unpack("<II", tab[4:4 + 8 * nchunks])]
    tab = rsrc(0, 4 * (nchunks + 1))  # types 8/10/12: offsets from the fork start
    if len(tab) < 4 * (nchunks + 1):
        raise DecmpfsError("bad chunk table")
    offs = struct.unpack_from(f"<{nchunks + 1}I", tab)
    if any(b < a for a, b in zip(offs, offs[1:], strict=False)):
        raise DecmpfsError("chunk offsets not increasing")
    return [(a, b - a) for a, b in zip(offs, offs[1:], strict=False)]


def read_compressed(attr: bytes, rsrc: ReadRsrc, offset: int, n: int) -> bytes:
    ctype, size = _header(attr)
    n = max(0, min(n, size - offset))
    if not n:
        return b""
    if ctype in ATTR_TYPES:
        return _chunk(ctype, attr[16:], size)[offset:offset + n]
    if ctype not in RSRC_TYPES:
        raise DecmpfsError(f"unsupported decmpfs type {ctype}")
    table = _rsrc_table(ctype, rsrc, size)
    out = bytearray()
    first, last = offset // CHUNK, (offset + n - 1) // CHUNK
    for i in range(first, last + 1):
        o, length = table[i]
        if length > 2 * CHUNK + 64:
            raise DecmpfsError("compressed chunk too large")
        raw = min(CHUNK, size - i * CHUNK)
        out += _chunk(ctype, rsrc(o, length), raw).ljust(raw, b"\0")
    skip = offset - first * CHUNK
    return bytes(out[skip:skip + n])
