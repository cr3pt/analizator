# FILE: src/analizator/imageio/vhd.py
"""Read-only VHD images (T-008e): fixed and dynamic disks, per Microsoft's "Virtual Hard Disk
Image Format Specification". Differencing disks are refused (they need the parent file).

Footer: last 512 bytes, "conectix", big-endian; current size at 48, disk type at 60, data offset
at 16. Dynamic header ("cxsparse"): BAT offset at 16, entries at 28, block size at 32. Each
allocated block is a sector bitmap (rounded to 512 bytes) followed by block-size bytes of data;
an unallocated block (0xFFFFFFFF) reads as zeros. The sector bitmap is ignored: for a dynamic
(non-differencing) disk, unwritten sectors are zero anyway. Checksums are not enforced (the dfvfs
sample carries wrong ones); evidence is read as it is.
"""
import struct

from analizator.contracts.types import ImageInfo
from analizator.imageio.blob import Blob, as_blob

FOOTER = b"conectix"
SECTOR = 512
FIXED, DYNAMIC, DIFFERENCING = 2, 3, 4
MAX_BLOCK = 1 << 28
MAX_ENTRIES = 1 << 24


def is_vhd(tail: bytes) -> bool:
    return tail[:8] == FOOTER


class VhdImage:
    def __init__(self, path: str | Blob) -> None:
        self._blob = as_blob(path)
        self._path = self._blob.name
        try:
            self._parse(self._blob.size)
        except Exception:
            self._blob.close()
            raise

    def _parse(self, file_size: int) -> None:
        if file_size < SECTOR:
            raise ValueError("file too small for a VHD")
        f = self._blob.pread(SECTOR, file_size - SECTOR)
        if f[:8] != FOOTER:
            raise ValueError("not a VHD (no conectix footer)")
        data_offset, = struct.unpack_from(">Q", f, 16)
        self._size, = struct.unpack_from(">Q", f, 48)
        self._type, = struct.unpack_from(">I", f, 60)
        self._footer = file_size - SECTOR
        self._bat: tuple[int, ...] = ()
        if self._type == FIXED:
            if self._size > file_size - SECTOR:
                raise ValueError("fixed VHD smaller than its declared size")
            return
        if self._type == DIFFERENCING:
            raise ValueError("differencing VHD: needs its parent image (not supported)")
        if self._type != DYNAMIC:
            raise ValueError(f"unsupported VHD disk type {self._type}")
        h = self._blob.pread(1024, data_offset)
        if len(h) != 1024 or h[:8] != b"cxsparse":
            raise ValueError("VHD dynamic header not found")
        bat_off, = struct.unpack_from(">Q", h, 16)
        entries, block = struct.unpack_from(">II", h, 28)
        if not SECTOR <= block <= MAX_BLOCK or block % SECTOR or entries > MAX_ENTRIES:
            raise ValueError("bad VHD block size or table")
        if entries * block < self._size:
            raise ValueError("VHD block table does not cover the disk")
        raw = self._blob.pread(4 * entries, bat_off)
        if len(raw) != 4 * entries:
            raise ValueError("VHD block table outside the file")
        self._bat = struct.unpack(f">{entries}I", raw)
        self._block = block
        self._bitmap = -(-(block // SECTOR) // (8 * SECTOR)) * SECTOR  # 1 bit per sector, padded

    def info(self) -> ImageInfo:
        return ImageInfo(self._path, self._size, "vhd", SECTOR)

    def read_at(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0:
            raise ValueError("offset and size must be non-negative")
        end = min(offset + size, self._size)
        if offset >= end:
            return b""
        if self._type == FIXED:
            return self._blob.pread(end - offset, offset)
        parts: list[bytes] = []
        while offset < end:
            n, rel = divmod(offset, self._block)
            want = min(self._block - rel, end - offset)
            sec = self._bat[n]
            if sec == 0xFFFFFFFF:
                parts.append(bytes(want))
            else:
                start = sec * SECTOR + self._bitmap + rel
                if start + want > self._footer:
                    raise ValueError("allocated VHD block outside data area")
                data = self._blob.pread(want, start)
                if len(data) != want:
                    raise ValueError("short allocated VHD block")
                parts.append(data)
            offset += want
        return b"".join(parts)

    def close(self) -> None:
        self._blob.close()

    def __enter__(self) -> VhdImage:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
