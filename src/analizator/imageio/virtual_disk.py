"""Read-only VirtualBox VDI 1.1 and standalone Parallels expanding HDS v2.

Both use a single little-endian 32-bit allocation table. Keep it packed and
resolve only requested blocks. Never resolve a parent or XML path from evidence.
"""
import struct
from typing import Self

from analizator.contracts.types import ImageInfo
from analizator.imageio.blob import Blob, as_blob

VDI_MAGIC = b"\x7f\x10\xda\xbe"
HDS_MAGIC = (b"WithoutFreeSpace", b"WithouFreSpacExt")
MAX_ENTRIES = 1 << 24
MAX_BLOCK = 1 << 28


class _MappedDisk:
    def __init__(self, path: str | Blob) -> None:
        self._blob = as_blob(path)
        try:
            self._info = self._parse(self._exact(0, min(512, self._blob.size)))
        except Exception:
            self._blob.close()
            raise

    def _exact(self, offset: int, length: int) -> bytes:
        if offset + length > self._blob.size:
            raise ValueError("virtual disk range outside file")
        data = self._blob.pread(length, offset)
        if len(data) != length:
            raise ValueError("short virtual disk read")
        return data

    def _parse(self, header: bytes) -> ImageInfo:
        raise NotImplementedError

    def _physical(self, entry: int) -> int | None:
        raise NotImplementedError

    def _load(self, size: int, block: int, entries: int, table: int, start: int) -> None:
        if not 512 <= block <= MAX_BLOCK or not 0 < size <= block * entries or entries > MAX_ENTRIES:
            raise ValueError("invalid virtual disk geometry")
        if not table + 4 * entries <= start <= self._blob.size:
            raise ValueError("invalid virtual disk data offset")
        self._block, self._start = block, start
        self._map = self._exact(table, 4 * entries)

    def info(self) -> ImageInfo:
        return self._info

    def read_at(self, offset: int, size: int) -> bytes:
        if self._blob.closed or min(offset, size) < 0:
            raise ValueError("closed virtual disk or negative read")
        end = min(offset + size, self._info.size)
        parts = []
        while offset < end:
            index, rel = divmod(offset, self._block)
            count = min(self._block - rel, end - offset)
            entry, = struct.unpack_from("<I", self._map, index * 4)
            base = self._physical(entry)
            parts.append(bytes(count) if base is None else self._exact(base + rel, count))
            offset += count
        return b"".join(parts)

    def close(self) -> None:
        self._blob.close()
        self._map = b""

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


class VdiImage(_MappedDisk):
    def _parse(self, header: bytes) -> ImageInfo:
        if len(header) < 456 or header[64:68] != VDI_MAGIC:
            raise ValueError("invalid VDI header")
        version, length, kind, flags = struct.unpack_from("<4I", header, 68)
        if version != 0x10001 or length < 384 or flags & ~0x100:
            raise ValueError("unsupported VDI version, header or flags")
        if kind not in (1, 2) or any(header[424:440]):
            raise ValueError("VDI requires a standalone base disk, undo and differencing images are unsupported")
        table, start = struct.unpack_from("<II", header, 340)
        sector, = struct.unpack_from("<I", header, 360)
        size, block, self._extra, entries, self._allocated = struct.unpack_from("<Q4I", header, 368)
        if table < 72 + length or sector not in (512, 4096) or size % sector:
            raise ValueError("invalid VDI table or sector size")
        if block < sector or block & (block - 1) or self._extra > MAX_BLOCK or self._allocated > entries:
            raise ValueError("invalid VDI block parameters")
        if entries != -(-size // block) or (kind == 2 and self._allocated != entries):
            raise ValueError("invalid VDI block count")
        self._fixed = kind == 2
        self._load(size, block, entries, table, start)
        return ImageInfo(self._blob.name, size, "vdi", sector)

    def _physical(self, entry: int) -> int | None:
        if entry in (0xFFFFFFFF, 0xFFFFFFFE) and not self._fixed:
            return None
        if entry >= self._allocated:
            raise ValueError("invalid VDI physical block")
        return self._start + entry * (self._block + self._extra) + self._extra


class HdsImage(_MappedDisk):
    def _parse(self, header: bytes) -> ImageInfo:
        if len(header) < 64 or header[:16] not in HDS_MAGIC:
            raise ValueError("invalid Parallels HDS header")
        version, _, _, tracks, entries, sectors, in_use, data = struct.unpack_from("<5IQII", header, 16)
        if version != 2 or in_use == 0x746F6E59:
            raise ValueError("unsupported or unclean Parallels HDS")
        extended = header[:16] == HDS_MAGIC[1]
        if not extended:
            sectors &= 0xFFFFFFFF
        self._unit = tracks * 512 if extended else 512
        start = data * 512 if data else (64 + entries * 4 + 511) // 512 * 512
        self._load(sectors * 512, tracks * 512, entries, 64, start)
        return ImageInfo(self._blob.name, sectors * 512, "hds", 512)

    def _physical(self, entry: int) -> int | None:
        if not entry:
            return None
        if entry * self._unit < self._start:
            raise ValueError("Parallels HDS block overlaps metadata")
        return entry * self._unit
