# FILE: tests/dmg_build.py
"""Builder of UDIF (.dmg) files with chosen chunk types, as parsed by imageio/dmg.py."""
import bz2
import lzma
import plistlib
import struct
import zlib

from analizator.imageio import dmg as d


def adc_literals(data: bytes) -> bytes:
    out = bytearray()
    for i in range(0, len(data), 128):
        part = data[i:i + 128]
        out += bytes([0x80 | (len(part) - 1)]) + part
    return bytes(out)


_COMPRESS = {d.RAW: lambda b: b, d.ZLIB: zlib.compress, d.BZIP2: bz2.compress, d.LZMA: lzma.compress,
             d.ADC: adc_literals, d.LZFSE: lambda b: b,  # LZFSE: payload not really compressed
             d.ZERO: lambda b: b"", d.IGNORE: lambda b: b""}


def mish(first: int, base: int, chunks: list[tuple[int, int, int, int, int]]) -> bytes:
    """chunks = (type, relative sector, sector count, offset from base, length)."""
    total = sum(c[2] for c in chunks)
    head = b"mish" + struct.pack(">IQQQII", 1, first, total, base, 0, 0) + bytes(24) + bytes(136)
    body = b"".join(struct.pack(">IIQQQQ", t, 0, s, n, o, ln) for t, s, n, o, ln in chunks)
    body += struct.pack(">IIQQQQ", d.END, 0, total, 0, 0, 0)
    return head + struct.pack(">I", len(chunks) + 1) + body


def build(tables: list[tuple[int, list[tuple[int, bytes]]]], prefix: bytes = b"") -> bytes:
    """tables = (first sector, [(chunk type, sector-aligned data)]); returns the .dmg bytes."""
    fork, blkx = bytearray(), []
    for n, (first, chunks) in enumerate(tables):
        base, rows, sec = len(fork), [], 0
        for kind, raw in chunks:
            comp = _COMPRESS[kind](raw)
            rows.append((kind, sec, len(raw) // 512, len(fork) - base, len(comp)))
            fork += comp
            sec += len(raw) // 512
        blkx.append({"Attributes": "0x0050", "Data": mish(first, base, rows), "ID": str(n), "Name": f"part {n}"})
    xml = plistlib.dumps({"resource-fork": {"blkx": blkx}})
    data_fork = len(prefix)
    xml_off = data_fork + len(fork)
    koly = b"koly" + struct.pack(">III", 4, 512, 1) + struct.pack(">QQQQQ", 0, data_fork, len(fork), 0, 0)
    koly += bytes(216 - len(koly)) + struct.pack(">QQ", xml_off, len(xml))
    sectors = max((f + sum(len(r) for _, r in c) // 512 for f, c in tables), default=0)
    koly += bytes(488 - len(koly)) + struct.pack(">IQ", 1, sectors)
    koly += bytes(512 - len(koly))
    return prefix + bytes(fork) + xml + koly
