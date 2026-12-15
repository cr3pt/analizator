# FILE: src/analizator/preview/ese_lzx.py
"""Plain LZ77 "LZXPRESS" decompression ([MS-XCA] 2.4), used by ESE for compressed long columns.

Output is capped at `size` (from the value header) and MAX_OUT; a match before the start of the
output or a truncated stream raises ValueError.
"""
import struct

MAX_OUT = 16 << 20


def _length(src: bytes, i: int, nibble: int) -> tuple[int, int, int]:
    """Extended match length after the 3-bit field was 7; returns (length, i, nibble index)."""
    if nibble == 0:
        length, nibble = src[i] & 0x0F, i
        i += 1
    else:
        length, nibble = src[nibble] >> 4, 0
    if length == 15:
        length = src[i]
        i += 1
        if length == 255:
            length, = struct.unpack_from("<H", src, i)
            i += 2
            if length == 0:
                length, = struct.unpack_from("<I", src, i)
                i += 4
            if length < 15 + 7:
                raise ValueError("bad LZXPRESS length")
            length -= 15 + 7
        length += 15
    return length + 7, i, nibble


def lzxpress_plain(src: bytes, size: int) -> bytes:
    size = min(size, MAX_OUT)
    out = bytearray()
    i, flags, nflags, nibble = 0, 0, 0, 0
    try:
        while i < len(src) and len(out) < size:
            if nflags == 0:
                flags, = struct.unpack_from("<I", src, i)
                i, nflags = i + 4, 32
            nflags -= 1
            if not flags & (1 << nflags):
                out.append(src[i])
                i += 1
                continue
            if i + 2 > len(src):
                break
            match, = struct.unpack_from("<H", src, i)
            i += 2
            length, offset = match & 7, (match >> 3) + 1
            if length == 7:
                length, i, nibble = _length(src, i, nibble)
            length += 3
            if offset > len(out):
                raise ValueError("LZXPRESS match before the start of the output")
            for _ in range(min(length, size - len(out))):
                out.append(out[-offset])
    except (IndexError, struct.error) as exc:
        raise ValueError("truncated LZXPRESS stream") from exc
    return bytes(out)
