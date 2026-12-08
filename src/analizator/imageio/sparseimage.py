# FILE: src/analizator/imageio/sparseimage.py
"""Read-only Apple .sparseimage ("sprs", T-008d), per libyal/libmodi "Mac OS disk image types".

4096-byte big-endian header: sectors per band (offset 8), image size in sectors (16; a 64-bit copy
at 28 in files written by macOS, cross-checked when both are set) and, from
offset 64, an array of 1-based band indexes. Array slot i holds the data at file offset
4096 + i * band size; band b maps to image offset (b - 1) * band size. Bands not listed read as
zeros. Hostile input: duplicate or out-of-range band indexes are refused.
"""
import os
import struct

from analizator.contracts.types import ImageInfo

SIGNATURE = b"sprs"
HEADER = 4096
SECTOR = 512
MAX_SLOTS = (HEADER - 64) // 4
_FLAGS = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)


def is_sparseimage(head: bytes) -> bool:
    return head[:4] == SIGNATURE


class SparseImage:
    def __init__(self, path: str) -> None:
        self._path = path
        self._fd = os.open(path, _FLAGS)
        try:
            self._parse(os.pread(self._fd, HEADER, 0), os.fstat(self._fd).st_size)
        except Exception:
            os.close(self._fd)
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
        nbands = -(-self._size // self._band)
        self._map: dict[int, int] = {}
        for slot, b in enumerate(struct.unpack_from(f">{MAX_SLOTS}I", h, 64)):
            if not b:
                continue
            if b > nbands or b - 1 in self._map:
                raise ValueError(f"bad band index {b} in sparse image")
            off = HEADER + slot * self._band
            if off >= file_size:
                raise ValueError("band outside the sparse image file")
            self._map[b - 1] = off
        if nbands > MAX_SLOTS:
            raise ValueError("sparse image with more bands than one header holds: not supported")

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
            data = os.pread(self._fd, want, base + rel) if base is not None else b""
            parts.append(data + bytes(want - len(data)))
            offset += want
        return b"".join(parts)

    def close(self) -> None:
        if self._fd >= 0:
            os.close(self._fd)
            self._fd = -1

    def __enter__(self) -> SparseImage:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
