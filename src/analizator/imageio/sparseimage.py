# FILE: src/analizator/imageio/sparseimage.py
"""Read-only Apple .sparseimage ("sprs", T-008d), per libyal/libmodi "Mac OS disk image types".

4096-byte big-endian header: sectors per band (offset 8), image size in sectors (16; a 64-bit copy
at 28 in files written by macOS, cross-checked when both are set) and, from offset 64, an array of
1008 1-based band indexes. Slot i of a header holds the data at header offset + 4096 + i * band
size; band b maps to image offset (b - 1) * band size. Bands not listed read as zeros.
Images with more bands chain further index headers (undocumented; layout taken from a hdiutil
sample made on macOS 27): the first header keeps the file offset of the next one as a 64-bit value
at offset 20, a continuation header ("sprs", sequence number at 4) keeps it at 12 and holds 1010
slots from offset 56. Hostile input: duplicate or out-of-range band indexes, headers outside the
file, out of order or out of sequence are refused.
"""
import struct

from analizator.contracts.types import ImageInfo
from analizator.imageio.blob import Blob, as_blob

SIGNATURE = b"sprs"
HEADER = 4096
SECTOR = 512
MAX_SLOTS = (HEADER - 64) // 4
NEXT_SLOTS = (HEADER - 56) // 4


def is_sparseimage(head: bytes) -> bool:
    return head[:4] == SIGNATURE


class SparseImage:
    def __init__(self, path: str | Blob) -> None:
        self._blob = as_blob(path)
        self._path = self._blob.name
        try:
            self._parse(self._blob.pread(HEADER, 0), self._blob.size)
        except Exception:
            self._blob.close()
            raise

    def _parse(self, h: bytes, file_size: int) -> None:
        if len(h) < HEADER or h[:4] != SIGNATURE:
            raise ValueError("not a sparse image (sprs)")
        per_band, sectors = struct.unpack_from(">I", h, 8)[0], struct.unpack_from(">I", h, 16)[0]
        sectors64 = struct.unpack_from(">Q", h, 28)[0]  # undocumented; equals the size in samples
        if sectors64 and sectors and sectors64 != sectors:
            raise ValueError("sparse image header: inconsistent image sizes")
        sectors = sectors64 or sectors
        if not 0 < per_band <= (1 << 21):
            raise ValueError("unsupported sparse image band size")
        self._band, self._size = per_band * SECTOR, sectors * SECTOR
        self._nbands = -(-self._size // self._band)
        self._map: dict[int, int] = {}
        self._add_slots(0, struct.unpack_from(f">{MAX_SLOTS}I", h, 64), file_size)
        self._follow_chain(struct.unpack_from(">Q", h, 20)[0], file_size)

    def _add_slots(self, base: int, slots: tuple[int, ...], file_size: int) -> None:
        for slot, b in enumerate(slots):
            if not b:
                continue
            if b > self._nbands or b - 1 in self._map:
                raise ValueError(f"bad band index {b} in sparse image")
            off = base + HEADER + slot * self._band
            if off >= file_size:
                raise ValueError("band outside the sparse image file")
            self._map[b - 1] = off

    def _follow_chain(self, nxt: int, file_size: int) -> None:
        prev, seq = 0, 0
        while nxt:
            # Headers only move forward: rules out loops and bounds the walk by the file size.
            if nxt < prev + HEADER or nxt + HEADER > file_size:
                raise ValueError("sparse image: bad index header offset")
            h = self._blob.pread(HEADER, nxt)
            if h[:4] != SIGNATURE or struct.unpack_from(">I", h, 4)[0] != seq:
                raise ValueError("sparse image: bad continuation header")
            self._add_slots(nxt, struct.unpack_from(f">{NEXT_SLOTS}I", h, 56), file_size)
            prev, seq, nxt = nxt, seq + 1, struct.unpack_from(">Q", h, 12)[0]

    def info(self) -> ImageInfo:
        return ImageInfo(self._path, self._size, "sparseimage", SECTOR)

    def read_at(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0:
            raise ValueError("offset and size must be non-negative")
        end = min(offset + size, self._size)
        parts: list[bytes] = []
        while offset < end:
            n, rel = divmod(offset, self._band)
            want = min(self._band - rel, end - offset)
            base = self._map.get(n)
            data = self._blob.pread(want, base + rel) if base is not None else b""
            parts.append(data + bytes(want - len(data)))
            offset += want
        return b"".join(parts)

    def close(self) -> None:
        self._blob.close()

    def __enter__(self) -> SparseImage:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
