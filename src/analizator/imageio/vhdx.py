# FILE: src/analizator/imageio/vhdx.py
"""Read-only VHDX images (T-008h), per Microsoft [MS-VHDX] v2.0: dynamic and fixed disks.

Layout: "vhdxfile" at 0; two headers ("head", CRC-32C) at 64 and 128 KiB, the valid one with the
higher sequence number wins; two region tables ("regi") at 192 and 256 KiB point to the block
allocation table (BAT) and the metadata region (block size, disk size, logical sector size, parent
flag). BAT: per chunk, chunk_ratio payload entries then one sector-bitmap entry; entry state in
bits 0-2 (6 = fully present, others read as zeros), file offset in MiB in bits 20-63.
Refused: differencing disks (need the parent) and a non-empty log (unclean shutdown: replaying it
would mean trusting and applying evidence-supplied writes; convert a copy with qemu-img instead).
"""
import struct
import sys
import uuid

from analizator.contracts.types import ImageInfo
from analizator.imageio.blob import Blob, as_blob
from analizator.native_core import kernel

_ranges = kernel("vhdx_ranges")
_crc32c = kernel("crc32c")

SIGNATURE = b"vhdxfile"
KIB, MIB = 1024, 1 << 20
BAT = uuid.UUID("2DC27766-F623-4200-9D64-115E9BFD4A08")
METADATA = uuid.UUID("8B7CA206-4790-4B9A-B8FE-575F050F886E")
FILE_PARAMS = uuid.UUID("CAA16737-FA36-4D43-B3B6-33F0AA44E76B")
DISK_SIZE = uuid.UUID("2FA54224-CD1B-4876-B211-5DBED83BF4B8")
SECTOR_SIZE = uuid.UUID("8141BF1D-A96F-4709-BA47-F233A8FAAB5F")
FULLY_PRESENT = 6
MAX_BAT = 1 << 26


def _crc_table() -> list[int]:
    out = []
    for n in range(256):
        c = n
        for _ in range(8):
            c = (c >> 1) ^ 0x82F63B78 if c & 1 else c >> 1
        out.append(c)
    return out


def _advance(table: list[int], base: list[int]) -> list[int]:
    """CRC contribution after one additional zero byte."""
    return [base[c & 0xFF] ^ (c >> 8) for c in table]


_CRC = _crc_table()
_CRC1 = _advance(_CRC, _CRC)
_CRC2 = _advance(_CRC1, _CRC)
_CRC3 = _advance(_CRC2, _CRC)


def crc32c(data: bytes) -> int:
    if _crc32c and type(data) is bytes:
        return _crc32c(data)
    c = 0xFFFFFFFF
    # Slicing by four. Explicit little-endian words also work on big-endian hosts.
    end = len(data) & ~3
    for word, in struct.iter_unpack("<I", memoryview(data)[:end]):
        c ^= word
        c = _CRC3[c & 255] ^ _CRC2[(c >> 8) & 255] ^ _CRC1[(c >> 16) & 255] ^ _CRC[c >> 24]
    for b in data[end:]:
        c = _CRC[(c ^ b) & 0xFF] ^ (c >> 8)
    return c ^ 0xFFFFFFFF


def _valid(block: bytes, magic: bytes) -> bool:
    if block[:4] != magic:
        return False
    stored, = struct.unpack_from("<I", block, 4)
    return crc32c(block[:4] + bytes(4) + block[8:]) == stored


class VhdxError(ValueError):
    pass


def is_vhdx(head: bytes) -> bool:
    return head[:8] == SIGNATURE


class VhdxImage:
    def __init__(self, path: str | Blob) -> None:
        self._blob = as_blob(path)
        self._path = self._blob.name
        try:
            self._parse(self._blob.size)
        except Exception:
            self._blob.close()
            raise

    def _pread(self, size: int, offset: int) -> bytes:
        data = self._blob.pread(size, offset)
        if len(data) != size:
            raise VhdxError("VHDX structure outside the file")
        return data

    def _header(self) -> None:
        valid = [h for h in (self._pread(4 * KIB, 64 * KIB), self._pread(4 * KIB, 128 * KIB)) if _valid(h, b"head")]
        if not valid:
            raise VhdxError("no valid VHDX header (checksum)")
        h = max(valid, key=lambda x: struct.unpack_from("<Q", x, 8)[0])
        if h[48:64] != bytes(16):
            raise VhdxError("VHDX log not empty (unclean shutdown): replay on a copy, e.g. qemu-img convert")
        if struct.unpack_from("<H", h, 66)[0] != 1:
            raise VhdxError("unsupported VHDX version")

    def _regions(self) -> dict[uuid.UUID, tuple[int, int]]:
        for off in (192 * KIB, 256 * KIB):
            t = self._pread(64 * KIB, off)
            if not _valid(t, b"regi"):
                continue
            count, = struct.unpack_from("<I", t, 8)
            if count > 2047:
                raise VhdxError("bad VHDX region table")
            out = {}
            for i in range(count):
                guid, foff, length, _ = struct.unpack_from("<16sQII", t, 16 + 32 * i)
                out[uuid.UUID(bytes_le=guid)] = (foff, length)
            return out
        raise VhdxError("no valid VHDX region table (checksum)")

    def _metadata(self, off: int, length: int) -> dict[uuid.UUID, bytes]:
        m = self._pread(min(length, MIB), off)
        if m[:8] != b"metadata":
            raise VhdxError("VHDX metadata table not found")
        count, = struct.unpack_from("<H", m, 10)
        items = {}
        for i in range(min(count, 2047)):
            guid, ioff, ilen, _ = struct.unpack_from("<16sIII", m, 32 + 32 * i)
            if ioff + ilen > len(m):
                raise VhdxError("VHDX metadata item outside the region")
            items[uuid.UUID(bytes_le=guid)] = m[ioff:ioff + ilen]
        return items

    def _parse(self, file_size: int) -> None:
        if self._pread(8, 0) != SIGNATURE:
            raise VhdxError("not a VHDX image")
        self._header()
        regions = self._regions()
        if BAT not in regions or METADATA not in regions:
            raise VhdxError("VHDX without BAT or metadata region")
        meta = self._metadata(*regions[METADATA])
        try:
            block, flags = struct.unpack("<II", meta[FILE_PARAMS][:8])
            self._size, = struct.unpack("<Q", meta[DISK_SIZE][:8])
            sector, = struct.unpack("<I", meta[SECTOR_SIZE][:4])
        except (KeyError, struct.error) as e:
            raise VhdxError("VHDX required metadata missing") from e
        if flags & 2:
            raise VhdxError("differencing VHDX: needs its parent image (not supported)")
        if not (MIB <= block <= 256 * MIB and block & (block - 1) == 0) or sector not in (512, 4096):
            raise VhdxError("bad VHDX block or sector size")
        self._block, self._sector = block, sector
        self._ratio = (1 << 23) * sector // block
        blocks = -(-self._size // block)
        entries = blocks + (blocks - 1) // self._ratio
        bat_off, bat_len = regions[BAT]
        if entries > MAX_BAT or 8 * entries > bat_len:
            raise VhdxError("VHDX BAT does not cover the disk")
        table = self._pread(8 * entries, bat_off)
        self._table = table if _ranges and sys.byteorder == "little" else None
        self._bat = memoryview(table).cast("Q") if self._table is not None else struct.unpack(f"<{entries}Q", table)

    def info(self) -> ImageInfo:
        return ImageInfo(self._path, self._size, "vhdx", self._sector)

    def read_at(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0:
            raise ValueError("offset and size must be non-negative")
        end = min(offset + size, self._size)
        if offset >= end:
            return b""
        if _ranges and self._table is not None:
            ranges = _ranges(self._table, self._block, self._ratio, offset, end)
            if ranges is not None:
                return b"".join(self._extent(start, want) for start, want in ranges)
        parts: list[bytes] = []
        while offset < end:
            b, rel = divmod(offset, self._block)
            want = min(self._block - rel, end - offset)
            entry = self._bat[b + b // self._ratio]
            start = (entry >> 20) * MIB + rel if entry & 7 == FULLY_PRESENT else None
            parts.append(self._extent(start, want))
            offset += want
        return b"".join(parts)

    def _extent(self, start: int | None, want: int) -> bytes:
        if start is None:
            return bytes(want)
        data = self._blob.pread(want, start)
        if len(data) != want:
            raise VhdxError(f"short allocated VHDX block at {start}")
        return data

    def close(self) -> None:
        self._blob.close()

    def __enter__(self) -> VhdxImage:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
