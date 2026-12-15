# FILE: tests/apfs_fixture.py
"""APFS fixture cut from the synthetic macOS image (scripts/apfs_fixture/build.py)."""
import gzip
import struct
from pathlib import Path

FIX = Path(__file__).parent / "data" / "apfs" / "synthetic_snap.fix.gz"
SNAP = "com.apple.TimeMachine.2026-11-22-120000.local"
DELETED = ["/Users/jdoe/Documents/eksport.zip", "/Users/jdoe/Documents/umowa_poufna.pdf",
           "/Users/jdoe/Pictures/IMG_0001.jpg", "/Users/jdoe/Pictures/IMG_0002.jpg",
           "/Users/jdoe/Pictures/diagram.png"]


class Blocks:
    """ImageSource over the fixture: kept blocks, zeros elsewhere."""

    def __init__(self) -> None:
        raw = gzip.decompress(FIX.read_bytes())
        assert raw[:8] == b"APFSFIX1"
        self.bs, self.count, n = struct.unpack_from("<IQI", raw, 8)
        self.blocks: dict[int, bytes] = {}
        pos = 24
        for _ in range(n):
            i, = struct.unpack_from("<I", raw, pos)
            self.blocks[i] = raw[pos + 4:pos + 4 + self.bs]
            pos += 4 + self.bs
        self.size = self.bs * self.count

    def read_at(self, off: int, n: int) -> bytes:
        out = bytearray()
        while n > 0 and off < self.size:
            i, skip = divmod(off, self.bs)
            take = min(n, self.bs - skip, self.size - off)
            out += self.blocks.get(i, bytes(self.bs))[skip:skip + take]
            off, n = off + take, n - take
        return bytes(out)


def write_raw(path: Path) -> str:
    """Sparse RAW file of the whole container (only the kept blocks are written)."""
    src = Blocks()
    with open(path, "wb") as f:
        f.truncate(src.size)
        for i, b in src.blocks.items():
            f.seek(i * src.bs)
            f.write(b)
    return str(path)
