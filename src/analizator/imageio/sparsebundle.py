# FILE: src/analizator/imageio/sparsebundle.py
"""Read-only .sparsebundle disk images (T-008b2): Info.plist + bands/<hex index> files.

Info.plist gives "size" (bytes) and "band-size"; band N holds bytes [N*band, (N+1)*band) and a
missing or short band reads as zeros. Encrypted bundles (a "token" file with an encrcdsa header)
are refused. Band names are built from numbers, never taken from the bundle, so no path in the
evidence can point the reader outside bands/.
"""
import os
import plistlib

from analizator.contracts.types import ImageInfo
from analizator.imageio.blob import BlobDir, FileDir

MAX_PLIST = 1 << 20
MAX_BAND = 1 << 30
BUNDLE_TYPE = "com.apple.diskimage.sparsebundle"


def is_sparsebundle(path: str) -> bool:
    return os.path.isdir(path) and os.path.isfile(os.path.join(path, "Info.plist"))


class SparseBundleImage:
    def __init__(self, path: str | BlobDir, sector_size: int = 512) -> None:
        self._dir: BlobDir = FileDir(path) if isinstance(path, str) else path
        self._path, self._sector = self._dir.name, sector_size
        try:
            self._parse()
        except Exception:
            self._dir.close()
            raise
        self.closed = False

    def _member(self, name: str, limit: int) -> bytes | None:
        blob = self._dir.open(name)
        if blob is None:
            return None
        if blob.size > limit:
            raise ValueError(f"{name} too large")
        return blob.pread(blob.size, 0)

    def _parse(self) -> None:
        raw = self._member("Info.plist", MAX_PLIST)
        if raw is None:
            raise ValueError("sparsebundle without Info.plist")
        meta = plistlib.loads(raw)
        if not isinstance(meta, dict) or meta.get("diskimage-bundle-type") != BUNDLE_TYPE:
            raise ValueError("not a sparsebundle (diskimage-bundle-type)")
        token = self._member("token", MAX_PLIST)
        if token is not None and token[:8] in (b"encrcdsa", b"cdsaencr"):
            raise ValueError("encrypted sparsebundle: not supported yet (T-008b3)")
        size, band = meta.get("size"), meta.get("band-size")
        if type(size) is not int or type(band) is not int or size < 0 or not 0 < band <= MAX_BAND:
            raise ValueError("sparsebundle Info.plist without valid size/band-size")
        self._size, self._band = size, band

    def info(self) -> ImageInfo:
        return ImageInfo(self._path, self._size, "sparsebundle", self._sector)

    def read_at(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0:
            raise ValueError("offset and size must be non-negative")
        if self.closed:
            raise ValueError("image is closed")
        end = min(offset + size, self._size)
        parts: list[bytes] = []
        while offset < end:
            n, rel = divmod(offset, self._band)
            want = min(self._band - rel, end - offset)
            blob = self._dir.open(f"bands/{n:x}")
            data = blob.pread(want, rel) if blob is not None else b""
            parts.append(data + bytes(want - len(data)))
            offset += want
        return b"".join(parts)

    def close(self) -> None:
        self.closed = True
        self._dir.close()

    def __enter__(self) -> SparseBundleImage:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
