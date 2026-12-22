# FILE: src/analizator/imageio/qcow2.py
"""Read-only QEMU qcow2 images (T-008g), versions 2 and 3, per qemu's docs/interop/qcow2.txt.

Big-endian header "QFI\\xfb"; a guest offset splits into L1 index, L2 index and offset within a
cluster. L2 entries: bit 62 = compressed (deflate or, in v3, zstd), bit 0 = reads as zeros,
bits 9-55 = host offset. Unallocated clusters read as zeros. Refused: backing files (need the
parent), encryption, external data files, extended L2 entries. Internal snapshots are ignored
(the active image is read). Compressed clusters are inflated with a cap of one cluster.
"""
import struct
import threading
import zlib
from collections import OrderedDict
from compression import zstd

from analizator.contracts.types import ImageInfo
from analizator.imageio.blob import Blob, as_blob

MAGIC = b"QFI\xfb"
OFFSET_MASK = 0x00FFFFFFFFFFFE00
COMPRESSED, ZERO = 1 << 62, 1
EXTERNAL_DATA, EXTENDED_L2 = 1 << 2, 1 << 4
KNOWN_INCOMPAT = 0x1F
MAX_L1 = 1 << 24


class Qcow2Error(ValueError):
    pass


def is_qcow2(head: bytes) -> bool:
    return head[:4] == MAGIC


class Qcow2Image:
    def __init__(self, path: str | Blob, cache_clusters: int = 16) -> None:
        self._blob = as_blob(path)
        self._path = self._blob.name
        self._lock = threading.Lock()
        self._l2: OrderedDict[int, tuple[int, ...]] = OrderedDict()
        self._clusters: OrderedDict[int, bytes] = OrderedDict()
        self._cap = cache_clusters
        try:
            self._parse(self._blob.pread(112, 0), self._blob.size)
        except Exception:
            self._blob.close()
            raise

    def _parse(self, h: bytes, file_size: int) -> None:
        if len(h) < 72 or h[:4] != MAGIC:
            raise Qcow2Error("not a qcow2 image")
        version, backing, _, bits, size, crypt, l1_size, l1_off = struct.unpack_from(">IQIIQIIQ", h, 4)
        if version not in (2, 3):
            raise Qcow2Error(f"unsupported qcow2 version {version}")
        if backing:
            raise Qcow2Error("qcow2 with a backing file: needs its parent image (not supported)")
        if crypt:
            raise Qcow2Error("encrypted qcow2: not supported")
        if not 9 <= bits <= 21:
            raise Qcow2Error("bad qcow2 cluster size")
        self._zstd = False
        if version == 3 and len(h) >= 104:
            incompat, = struct.unpack_from(">Q", h, 72)
            if incompat & (EXTERNAL_DATA | EXTENDED_L2) or incompat & ~KNOWN_INCOMPAT:
                raise Qcow2Error(f"unsupported qcow2 features 0x{incompat:x}")
            header_len, = struct.unpack_from(">I", h, 100)
            self._zstd = header_len > 104 and len(h) > 104 and h[104] == 1
        self._bits, self._cluster, self._size = bits, 1 << bits, size
        self._l2_entries = self._cluster // 8
        if l1_size > MAX_L1 or l1_size * self._l2_entries * self._cluster < size or l1_off >= file_size:
            raise Qcow2Error("bad qcow2 L1 table")
        raw = self._blob.pread(8 * l1_size, l1_off)
        if len(raw) != 8 * l1_size:
            raise Qcow2Error("qcow2 L1 table outside the file")
        self._l1 = struct.unpack(f">{l1_size}Q", raw)
        self._file_size = file_size

    def info(self) -> ImageInfo:
        return ImageInfo(self._path, self._size, "qcow2", 512)

    def _table(self, n: int) -> tuple[int, ...]:
        if n in self._l2:
            self._l2.move_to_end(n)
            return self._l2[n]
        off = self._l1[n] & OFFSET_MASK
        if not off:
            table: tuple[int, ...] = (0,) * self._l2_entries
        else:
            raw = self._blob.pread(self._cluster, off)
            if len(raw) != self._cluster:
                raise Qcow2Error("qcow2 L2 table outside the file")
            table = struct.unpack(f">{self._l2_entries}Q", raw)
        self._l2[n] = table
        if len(self._l2) > 64:
            self._l2.popitem(last=False)
        return table

    def _inflate(self, entry: int) -> bytes:
        if entry in self._clusters:
            self._clusters.move_to_end(entry)
            return self._clusters[entry]
        x = 62 - (self._bits - 8)
        off = entry & ((1 << x) - 1)
        length = (((entry >> x) & ((1 << (self._bits - 8)) - 1)) + 1) * 512 - (off & 511)
        src = self._blob.pread(length, off)
        try:
            if self._zstd:
                data = zstd.ZstdDecompressor().decompress(src, max_length=self._cluster)
            else:
                data = zlib.decompressobj(-15).decompress(src, self._cluster)
        except (zlib.error, zstd.ZstdError) as e:
            raise Qcow2Error(f"corrupt compressed cluster at {off}: {e}") from e
        if len(data) != self._cluster:
            raise Qcow2Error(f"short decompressed qcow2 cluster at {off}")
        self._clusters[entry] = data
        if len(self._clusters) > self._cap:
            self._clusters.popitem(last=False)
        return data

    def _cluster_bytes(self, c: int, rel: int, want: int) -> bytes:
        entry = self._table(c // self._l2_entries)[c % self._l2_entries]
        if entry & COMPRESSED:
            return self._inflate(entry & ~(3 << 62))[rel:rel + want]
        off = entry & OFFSET_MASK
        if entry & ZERO or not off:
            return bytes(want)
        data = self._blob.pread(want, off + rel)
        if len(data) != want:
            raise Qcow2Error(f"short allocated qcow2 cluster at {off + rel}")
        return data

    def read_at(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0:
            raise ValueError("offset and size must be non-negative")
        end = min(offset + size, self._size)
        parts: list[bytes] = []
        with self._lock:
            while offset < end:
                c, rel = divmod(offset, self._cluster)
                want = min(self._cluster - rel, end - offset)
                parts.append(self._cluster_bytes(c, rel, want))
                offset += want
        return b"".join(parts)

    def close(self) -> None:
        self._blob.close()
        self._clusters.clear()

    def __enter__(self) -> Qcow2Image:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
