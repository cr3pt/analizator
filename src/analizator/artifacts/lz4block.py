# FILE: src/analizator/artifacts/lz4block.py
"""Bounded pure-Python decoder for Apple's LZ4 framing used in tracev3 ChunkSets (T-016d1).

Stream = blocks "bv41" (u32 raw size, u32 compressed size, LZ4 block), "bv4-" (u32 size, raw
bytes) and the end marker "bv4$". Matches may reach back into earlier blocks of the same stream,
so every block is decoded into one shared output buffer.
"""
import struct

from analizator.native_core import kernel

_decode_block_stream = kernel("decode_block_stream")


MAX_OUTPUT = 64 << 20


class LZ4Error(ValueError):
    pass


def _varlen(src: bytes, pos: int, n: int) -> tuple[int, int]:
    if n != 15:
        return n, pos
    while True:
        if pos >= len(src):
            raise LZ4Error("truncated length")
        b = src[pos]
        pos += 1
        n += b
        if b != 255:
            return n, pos


def decode_block(src: bytes, out: bytearray, raw_size: int) -> None:
    """Append one LZ4 block (raw_size bytes once decoded) to out, which holds the history."""
    limit = len(out) + raw_size
    pos = 0
    while pos < len(src):
        token = src[pos]
        pos += 1
        lit, pos = _varlen(src, pos, token >> 4)
        if pos + lit > len(src) or len(out) + lit > limit:
            raise LZ4Error("literal run out of bounds")
        out += src[pos:pos + lit]
        pos += lit
        if pos >= len(src):
            break
        if pos + 2 > len(src):
            raise LZ4Error("truncated match offset")
        off = src[pos] | (src[pos + 1] << 8)
        pos += 2
        mlen, pos = _varlen(src, pos, token & 15)
        mlen += 4
        if off == 0 or off > len(out) or len(out) + mlen > limit:
            raise LZ4Error("match out of bounds")
        start = len(out) - off
        if off >= mlen:
            out += out[start:start + mlen]
        else:
            chunk = bytes(out[start:])
            reps, rest = divmod(mlen, off)
            out += chunk * reps + chunk[:rest]
    if len(out) != limit:
        raise LZ4Error("decoded size mismatch")


def decompress_stream(data: bytes, max_output: int = MAX_OUTPUT) -> bytes:
    if _decode_block_stream and type(data) is bytes and 0 <= max_output < 1 << 63:
        try:
            return _decode_block_stream(data, max_output, True)
        except ValueError as exc:
            raise LZ4Error(str(exc)) from exc
    out = bytearray()
    pos = 0
    while pos + 4 <= len(data):
        tag = data[pos:pos + 4]
        if tag == b"bv4$":
            return bytes(out)
        if tag == b"bv41":
            if pos + 12 > len(data):
                raise LZ4Error("truncated block header")
            raw, comp = struct.unpack_from("<II", data, pos + 4)
            body = data[pos + 12:pos + 12 + comp]
            if len(body) != comp or len(out) + raw > max_output:
                raise LZ4Error("block exceeds limits")
            decode_block(body, out, raw)
            pos += 12 + comp
        elif tag == b"bv4-":
            if pos + 8 > len(data):
                raise LZ4Error("truncated block header")
            (raw,) = struct.unpack_from("<I", data, pos + 4)
            body = data[pos + 8:pos + 8 + raw]
            if len(body) != raw or len(out) + raw > max_output:
                raise LZ4Error("block exceeds limits")
            out += body
            pos += 8 + raw
        else:
            raise LZ4Error(f"unknown block marker {tag!r}")
    raise LZ4Error("missing end marker")
