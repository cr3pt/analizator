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

_FLAGS = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
MAX_PLIST = 1 << 20
MAX_BAND = 1 << 30
BUNDLE_TYPE = "com.apple.diskimage.sparsebundle"


def is_sparsebundle(path: str) -> bool:
    return os.path.isdir(path) and os.path.isfile(os.path.join(path, "Info.plist"))


class SparseBundleImage:
    def __init__(self, path: str, sector_size: int = 512) -> None:
        self._path, self._sector = path, sector_size
        info = os.path.join(path, "Info.plist")
        if os.path.getsize(info) > MAX_PLIST:
            raise ValueError("Info.plist too large")
        with open(info, "rb") as fh:
            meta = plistlib.load(fh)
        if meta.get("diskimage-bundle-type") != BUNDLE_TYPE:
            raise ValueError("not a sparsebundle (diskimage-bundle-type)")
        token = os.path.join(path, "token")
        if os.path.isfile(token) and os.path.getsize(token) > 0:
            with open(token, "rb") as fh:
                if fh.read(8) in (b"encrcdsa", b"cdsaencr"):
                    raise ValueError("encrypted sparsebundle: not supported yet (T-008b3)")
        size, band = meta.get("size"), meta.get("band-size")
        if type(size) is not int or type(band) is not int or size < 0 or not 0 < band <= MAX_BAND:
            raise ValueError("sparsebundle Info.plist without valid size/band-size")
        self._size, self._band = size, band
        self._fds: dict[int, int | None] = {}

    def info(self) -> ImageInfo:
        return ImageInfo(self._path, self._size, "sparsebundle", self._sector)

    def _fd(self, n: int) -> int | None:
        if n not in self._fds:
            if len(self._fds) >= 64:  # bound open descriptors
                for fd in self._fds.values():
                    if fd is not None:
                        os.close(fd)
                self._fds.clear()
            try:
                self._fds[n] = os.open(os.path.join(self._path, "bands", format(n, "x")), _FLAGS)
            except FileNotFoundError:
                self._fds[n] = None
        return self._fds[n]

    def read_at(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0:
            raise ValueError("offset and size must be non-negative")
        end = min(offset + size, self._size)
        parts: list[bytes] = []
        while offset < end:
            n, rel = divmod(offset, self._band)
            want = min(self._band - rel, end - offset)
            fd = self._fd(n)
            data = os.pread(fd, want, rel) if fd is not None else b""
            parts.append(data + bytes(want - len(data)))
            offset += want
        return b"".join(parts)

    def close(self) -> None:
        for fd in self._fds.values():
            if fd is not None:
                os.close(fd)
        self._fds.clear()

    def __enter__(self) -> SparseBundleImage:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
