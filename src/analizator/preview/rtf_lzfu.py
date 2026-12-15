# FILE: src/analizator/preview/rtf_lzfu.py
"""Compressed RTF of Outlook messages (PidTagRtfCompressed, MS-OXRTFCP), decompressed in the worker."""
import struct
import zlib

from analizator.preview.plugin import PreviewError

PREBUF = (b"{\\rtf1\\ansi\\mac\\deff0\\deftab720{\\fonttbl;}{\\f0\\fnil \\froman \\fswiss \\fmodern \\fscript "
          b"\\fdecor MS Sans SerifSymbolArialTimes New RomanCourier{\\colortbl\\red0\\green0\\blue0\r\n\\par "
          b"\\pard\\plain\\f0\\fs20\\b\\i\\u\\tab\\tx")
COMPRESSED, UNCOMPRESSED = 0x75465A4C, 0x414C454D  # "LZFu", "MELA"
MAX_OUT = 64 << 20


def decompress(data: bytes) -> bytes:
    if len(data) < 16:
        raise PreviewError("compressed RTF: header too short")
    comp_size, raw_size, magic, crc = struct.unpack_from("<IIII", data, 0)
    body = data[16:4 + comp_size]
    if magic == UNCOMPRESSED:
        return body[:raw_size]
    if magic != COMPRESSED:
        raise PreviewError(f"compressed RTF: unknown magic {magic:#x}")
    if zlib.crc32(body, 0xFFFFFFFF) ^ 0xFFFFFFFF != crc:  # MS-OXRTFCP: CRC-32 table, start 0, no final xor
        raise PreviewError("compressed RTF: CRC mismatch")
    limit = min(raw_size, MAX_OUT)
    window = bytearray(PREBUF.ljust(4096, b"\0"))
    wpos, out, pos = len(PREBUF), bytearray(), 0
    while pos < len(body) and len(out) < limit:
        flags = body[pos]
        pos += 1
        for bit in range(8):
            if pos >= len(body) or len(out) >= limit:
                break
            if not flags >> bit & 1:
                c = body[pos]
                pos += 1
                out.append(c)
                window[wpos] = c
                wpos = (wpos + 1) & 0xFFF
                continue
            if pos + 2 > len(body):
                break
            ref = body[pos] << 8 | body[pos + 1]
            pos += 2
            off, length = ref >> 4, (ref & 0xF) + 2
            if off == wpos:  # end marker
                return bytes(out)
            for _ in range(length):
                c = window[off]
                off = (off + 1) & 0xFFF
                out.append(c)
                window[wpos] = c
                wpos = (wpos + 1) & 0xFFF
    return bytes(out[:limit])
