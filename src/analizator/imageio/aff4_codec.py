# FILE: src/analizator/imageio/aff4_codec.py
"""Chunk decompressors for AFF4 image streams (T-067): raw Snappy and LZ4 block format in pure
Python (no native code for hostile input), zlib/deflate from the standard library. Every length
and copy offset is checked; output never exceeds the chunk size."""
import zlib

SNAPPY = ("http://code.google.com/p/snappy/", "https://github.com/google/snappy")
LZ4 = ("https://code.google.com/p/lz4/", "http://code.google.com/p/lz4/")
ZLIB = ("https://www.ietf.org/rfc/rfc1950.txt", "http://www.zlib.net/")
DEFLATE = ("https://tools.ietf.org/html/rfc1951", "https://www.ietf.org/rfc/rfc1951.txt")
STORED = ("http://aff4.org/Schema#compression/stored", "http://aff4.org/Schema#NullCompressor",
          "https://aff4.org/Schema#NullCompressor")


class CodecError(ValueError):
    pass


def _copy(out: bytearray, offset: int, length: int, limit: int) -> None:
    if offset <= 0 or offset > len(out) or len(out) + length > limit:
        raise CodecError("bad back-reference")
    start = len(out) - offset
    if offset >= length:
        out += out[start:start + length]
    else:  # overlapping run
        for i in range(length):
            out.append(out[start + i])


def snappy(data: bytes, limit: int) -> bytes:
    pos, size, shift = 0, 0, 0
    while True:  # uncompressed length (varint)
        if pos >= len(data) or shift > 28:
            raise CodecError("bad snappy header")
        b = data[pos]
        pos += 1
        size |= (b & 0x7F) << shift
        shift += 7
        if b < 0x80:
            break
    if size > limit:
        raise CodecError("snappy chunk larger than the chunk size")
    out = bytearray()
    while pos < len(data):
        tag = data[pos]
        pos += 1
        kind = tag & 3
        if kind == 0:
            n = tag >> 2
            if n >= 60:
                extra = n - 59
                n = int.from_bytes(data[pos:pos + extra], "little")
                pos += extra
            n += 1
            if pos + n > len(data) or len(out) + n > size:
                raise CodecError("bad snappy literal")
            out += data[pos:pos + n]
            pos += n
            continue
        if kind == 1:
            length, offset = 4 + ((tag >> 2) & 7), ((tag >> 5) << 8) | data[pos]
            pos += 1
        else:
            extra = 2 if kind == 2 else 4
            length, offset = (tag >> 2) + 1, int.from_bytes(data[pos:pos + extra], "little")
            pos += extra
        if pos > len(data):
            raise CodecError("truncated snappy copy")
        _copy(out, offset, length, size)
    if len(out) != size:
        raise CodecError("snappy output length mismatch")
    return bytes(out)


def lz4_block(data: bytes, limit: int) -> bytes:
    out, pos = bytearray(), 0
    while pos < len(data):
        token = data[pos]
        pos += 1
        n = token >> 4
        if n == 15:
            while True:
                if pos >= len(data):
                    raise CodecError("truncated lz4 length")
                b = data[pos]
                pos += 1
                n += b
                if b != 255:
                    break
        if pos + n > len(data) or len(out) + n > limit:
            raise CodecError("bad lz4 literal")
        out += data[pos:pos + n]
        pos += n
        if pos == len(data):
            break  # last sequence: literals only
        if pos + 2 > len(data):
            raise CodecError("truncated lz4 offset")
        offset = data[pos] | data[pos + 1] << 8
        pos += 2
        m = token & 15
        if m == 15:
            while True:
                if pos >= len(data):
                    raise CodecError("truncated lz4 match")
                b = data[pos]
                pos += 1
                m += b
                if b != 255:
                    break
        _copy(out, offset, m + 4, limit)
    return bytes(out)


def decompress(method: str, data: bytes, chunk_size: int, expected: int | None = None) -> bytes:
    """One chunk. A chunk whose stored length is its full length (chunk_size, or `expected` for the
    last, shorter chunk of a stream) was not worth compressing and is stored as is."""
    if method in STORED or len(data) in (chunk_size, expected):
        return data
    if method in SNAPPY:
        return snappy(data, chunk_size)
    if method in LZ4:
        return lz4_block(data, chunk_size)
    if method in ZLIB or method in DEFLATE:
        d = zlib.decompressobj(15 if method in ZLIB else -15)
        out = d.decompress(data, chunk_size)
        if d.unconsumed_tail:
            raise CodecError("deflate chunk larger than the chunk size")
        return out
    raise CodecError(f"unsupported AFF4 compression {method[:100]!r}")
