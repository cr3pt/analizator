# FILE: tests/aff4_build.py
"""Builds AFF4 Standard v1.0 containers in memory for tests (T-067): an ImageStream in bevies
(stored, deflate, lz4 or a hand-made Snappy encoding), a Map over it with symbolic targets, and
the information.turtle that ties them together."""
import io
import struct
import zipfile
import zlib
from urllib.parse import quote

AFF4 = "http://aff4.org/Schema#"
METHODS = {"stored": AFF4 + "NullCompressor", "deflate": "https://tools.ietf.org/html/rfc1951",
           "lz4": "https://code.google.com/p/lz4/", "snappy": "http://code.google.com/p/snappy/"}


def snappy_encode(data: bytes) -> bytes:
    """Valid Snappy: varint length, then 4-byte literals and 2-byte-offset copies of earlier bytes."""
    out = bytearray()
    n = len(data)
    while True:
        out.append((n & 0x7F) | (0x80 if n > 0x7F else 0))
        n >>= 7
        if not n:
            break
    pos = 0
    while pos < len(data):
        m = 0
        if pos >= 4:
            while pos + m < len(data) and m < 64 and data[pos + m] == data[pos + m - 4]:
                m += 1
        if m >= 4:
            out += bytes([((m - 1) << 2) | 2]) + struct.pack("<H", 4)
            pos += m
        else:
            lit = data[pos:pos + 4]
            out += bytes([(len(lit) - 1) << 2]) + lit
            pos += len(lit)
    return bytes(out)


def _compress(method: str, chunk: bytes, size: int) -> bytes:
    if method == "stored":
        return chunk
    if method == "deflate":
        c = zlib.compressobj(9, zlib.DEFLATED, -15)
        z = c.compress(chunk) + c.flush()
    elif method == "lz4":
        import lz4.block

        z = lz4.block.compress(chunk, store_size=False)
    else:
        z = snappy_encode(chunk)
    return z if len(z) < size else chunk  # incompressible chunks are stored whole


def build(stream: bytes, ranges: list[tuple[int, int, int, int]], targets: list[str], size: int,
          method: str = "snappy", chunk: int = 4096, per_bevy: int = 2, volume: str = "aff4://vol-1",
          extra: str = "", members: dict[str, bytes] | None = None) -> bytes:
    """ranges: (map offset, length, target offset, target index); targets: IRIs (stream = aff4://s1)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as z:
        z.comment = volume.encode()
        z.writestr("container.description", volume)
        z.writestr("version.txt", "major=1\nminor=0\ntool=test\n")
        chunks = [stream[i:i + chunk] for i in range(0, len(stream), chunk)]
        for b in range(0, len(chunks), per_bevy):
            data, index = b"", b""
            for c in chunks[b:b + per_bevy]:
                cz = _compress(method, c, chunk)
                index += struct.pack("<QI", len(data), len(cz))
                data += cz
            name = quote(f"aff4://s1/{b // per_bevy:08d}", safe="/")
            z.writestr(name, data)
            z.writestr(name + ".index", index)
        mp = b"".join(struct.pack("<QQQI", *r) for r in ranges)
        z.writestr(quote("aff4://m1/map", safe="/"), mp)
        z.writestr(quote("aff4://m1/idx", safe="/"), "\n".join(targets) + "\n")
        for k, v in (members or {}).items():
            z.writestr(k, v)
        z.writestr("information.turtle", f"""@prefix aff4: <{AFF4}> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .
@prefix : <{volume}> .
<aff4://s1> a aff4:ImageStream ; aff4:chunkSize "{chunk}"^^xsd:int ; aff4:chunksInSegment "{per_bevy}"^^xsd:int ;
    aff4:compressionMethod <{METHODS[method]}> ; aff4:size "{len(stream)}"^^xsd:long ; aff4:stored : .
<aff4://m1> a aff4:Map ; aff4:size "{size}"^^xsd:long ; aff4:mapGapDefaultStream aff4:Zero ;
    aff4:dependentStream <aff4://s1> .
<aff4://img> a aff4:DiskImage , aff4:Image ; aff4:dataStream <aff4://m1> ; aff4:size "{size}"^^xsd:long ;
    aff4:blockSize "512"^^xsd:int ; aff4:caseNumber "K-1 \\"x\\"" .
{extra}""")
    return buf.getvalue()
