# FILE: src/analizator/imageio/vmdk.py
"""Read-only VMDK hosted sparse extents (T-008f): monolithicSparse and streamOptimized, one file.

Per VMware's "Virtual Disk Format 5.0": little-endian "KDMV" header; capacity and grain size in
sectors; grain directory (GD) of u32 sector numbers of grain tables (GT), each GT holding
numGTEsPerGT u32 grain sector numbers. 0 = never written (zeros), 1 = zeroed grain. streamOptimized
images keep the GD in a footer header (file end - 1024) and store each grain as a marker
{u64 lba, u32 size} + deflate data, inflated with a cap of one grain. Descriptor-only VMDKs
(flat/split extents, other files) are refused: they need files next to the evidence.
"""
import struct
import threading
import zlib
from collections import OrderedDict

from analizator.contracts.types import ImageInfo
from analizator.imageio.blob import Blob, as_blob

MAGIC = b"KDMV"
SECTOR = 512
GD_AT_END = 0xFFFFFFFFFFFFFFFF
COMPRESSED = 1 << 16
MAX_GRAIN = 1 << 17  # sectors (64 MiB)
MAX_GTES = 1 << 16
MAX_GD = 1 << 24
_HDR = struct.Struct("<4sIIQQQQIQQQ")


class VmdkError(ValueError):
    pass


def is_vmdk(head: bytes) -> bool:
    return head[:4] == MAGIC


class VmdkImage:
    def __init__(self, path: str | Blob, cache_grains: int = 16) -> None:
        self._blob = as_blob(path)
        self._path = self._blob.name
        self._lock = threading.Lock()
        self._gts: OrderedDict[int, tuple[int, ...]] = OrderedDict()
        self._grains: OrderedDict[int, bytes] = OrderedDict()
        self._cap = cache_grains
        try:
            self._parse(self._blob.size)
        except Exception:
            self._blob.close()
            raise

    def _header(self, offset: int) -> tuple:
        raw = self._blob.pread(_HDR.size, offset)
        if len(raw) < _HDR.size or raw[:4] != MAGIC:
            raise VmdkError("not a VMDK sparse extent (KDMV)")
        return _HDR.unpack(raw)

    def _check_descriptor(self, sector: int, length: int) -> None:
        if length > 2048 or (sector + length) * SECTOR > self._blob.size:
            raise VmdkError("invalid embedded VMDK descriptor range")
        raw = self._blob.pread(length * SECTOR, sector * SECTOR)
        if len(raw) != length * SECTOR:
            raise VmdkError("short embedded VMDK descriptor")
        for line in raw.partition(b"\0")[0].splitlines():
            key, _, value = line.partition(b"=")
            name = key.strip().lower()
            field = value.partition(b"#")[0].strip().strip(b'"').lower()
            if name == b"parentfilenamehint" or (name == b"parentcid" and field != b"ffffffff"):
                raise VmdkError("differencing VMDK needs a parent disk")
            if name == b"createtype" and field not in (b"monolithicsparse", b"streamoptimized"):
                raise VmdkError("unsupported VMDK extent layout")

    def _parse(self, file_size: int) -> None:
        _, version, flags, capacity, grain, desc, length, gtes, _, gd, _ = self._header(0)
        if desc and length:
            self._check_descriptor(desc, length)
        if gd == GD_AT_END:  # streamOptimized: the real header is the footer
            if file_size < 1536:
                raise VmdkError("streamOptimized VMDK without footer")
            _, version, flags, capacity, grain, _, _, gtes, _, gd, _ = self._header(file_size - 1024)
        if version not in (1, 2, 3):
            raise VmdkError(f"unsupported VMDK version {version}")
        if not (1 <= grain <= MAX_GRAIN and grain & (grain - 1) == 0) or not 1 <= gtes <= MAX_GTES:
            raise VmdkError("bad VMDK grain size or grain table size")
        span = grain * gtes
        entries = -(-capacity // span)
        if entries > MAX_GD or gd * SECTOR >= file_size:
            raise VmdkError("bad VMDK grain directory")
        raw = self._blob.pread(4 * entries, gd * SECTOR)
        if len(raw) != 4 * entries:
            raise VmdkError("VMDK grain directory outside the file")
        self._gd = struct.unpack(f"<{entries}I", raw)
        self._size, self._grain, self._gtes = capacity * SECTOR, grain * SECTOR, gtes
        self._compressed = bool(flags & COMPRESSED)
        self._file_size = file_size

    def info(self) -> ImageInfo:
        return ImageInfo(self._path, self._size, "vmdk", SECTOR)

    def _table(self, n: int) -> tuple[int, ...]:
        if n in self._gts:
            self._gts.move_to_end(n)
            return self._gts[n]
        sec = self._gd[n]
        if sec == 0:
            table: tuple[int, ...] = (0,) * self._gtes
        else:
            raw = self._blob.pread(4 * self._gtes, sec * SECTOR)
            if len(raw) != 4 * self._gtes:
                raise VmdkError("VMDK grain table outside the file")
            table = struct.unpack(f"<{self._gtes}I", raw)
        self._gts[n] = table
        if len(self._gts) > 64:
            self._gts.popitem(last=False)
        return table

    def _inflate(self, sec: int) -> bytes:
        if sec in self._grains:
            self._grains.move_to_end(sec)
            return self._grains[sec]
        marker = self._blob.pread(12, sec * SECTOR)
        if len(marker) != 12:
            raise VmdkError("truncated VMDK grain marker")
        _, size = struct.unpack("<QI", marker)
        if size > self._grain * 2 + 1024 or sec * SECTOR + 12 + size > self._file_size:
            raise VmdkError("invalid VMDK compressed grain size")
        d = zlib.decompressobj()
        try:
            data = d.decompress(self._blob.pread(size, sec * SECTOR + 12), self._grain)
        except zlib.error as e:
            raise VmdkError(f"corrupt compressed grain at sector {sec}: {e}") from e
        self._grains[sec] = data
        if len(self._grains) > self._cap:
            self._grains.popitem(last=False)
        return data

    def _grain_bytes(self, g: int, rel: int, want: int) -> bytes:
        sec = self._table(g // self._gtes)[g % self._gtes]
        if sec <= 1:
            return bytes(want)
        if self._compressed:
            data = self._inflate(sec)[rel:rel + want]
        else:
            data = self._blob.pread(want, sec * SECTOR + rel)
        if len(data) != want:
            raise VmdkError("truncated allocated VMDK grain")
        return data

    def read_at(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0:
            raise ValueError("offset and size must be non-negative")
        end = min(offset + size, self._size)
        parts: list[bytes] = []
        with self._lock:
            while offset < end:
                g, rel = divmod(offset, self._grain)
                want = min(self._grain - rel, end - offset)
                data = self._grain_bytes(g, rel, want)
                parts.append(data)
                offset += want
        return b"".join(parts)

    def close(self) -> None:
        self._blob.close()
        self._grains.clear()

    def __enter__(self) -> VmdkImage:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
