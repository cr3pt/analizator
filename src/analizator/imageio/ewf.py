"""E01/Ex01 (EWF) image source on top of libewf's pyewf. Read-only (SPEC 4.1)."""
import threading
from types import ModuleType, TracebackType
from typing import Any

from analizator.contracts.types import ImageInfo

EWF1 = b"EVF\x09\x0d\x0a\xff\x00"
EWF2 = b"EVF2\x0d\x0a\x81\x00"
LOGICAL = (b"LVF\x09\x0d\x0a\xff\x00", b"LEF2\x0d\x0a\x81\x00")
_HASH_IDS = {"md5": "MD5", "sha1": "SHA1"}


def load_pyewf() -> ModuleType:
    try:
        import pyewf
    except ImportError as exc:
        raise RuntimeError("pyewf is not installed (pip install libewf-python)") from exc
    return pyewf


class BlobFile:
    """The file-object interface libewf's open_file_objects uses, over an imageio Blob (T-037d)."""

    def __init__(self, blob: Any) -> None:
        self._blob, self._pos = blob, 0

    def read(self, size: int = -1) -> bytes:
        n = self._blob.size - self._pos if size is None or size < 0 else size
        data = self._blob.pread(max(0, min(n, self._blob.size - self._pos)), self._pos)
        self._pos += len(data)
        return data

    def seek(self, offset: int, whence: int = 0) -> int:
        base = {0: 0, 1: self._pos, 2: self._blob.size}[whence]
        if base + offset < 0:
            raise OSError("negative seek position")
        self._pos = base + offset
        return self._pos

    def tell(self) -> int:
        return self._pos

    get_offset = tell

    def get_size(self) -> int:
        return int(self._blob.size)

    def close(self) -> None:
        pass


class EwfImage:
    """Media data of an EWF image set: a path (segments found by pyewf.glob) or, in the worker,
    the segment files as Blobs served by the parent (T-037d)."""

    def __init__(self, path: str | list[Any], fmt: str = "e01", ewf: Any = None) -> None:
        self._ewf = ewf or load_pyewf()
        self._fmt = fmt
        self._lock = threading.Lock()
        if isinstance(path, str):
            self._path = path
            names = list(self._ewf.glob(path))
            if not names:
                raise FileNotFoundError(path)
            self._h: Any = self._ewf.handle()
            self._h.open(names, mode="r")
        else:
            self._h = self._ewf.handle()
            self._path = "<ipc>"
            self._files = [BlobFile(b) for b in path]
            self._h.open_file_objects(self._files, mode="r")
        try:
            self._size = int(self._h.get_media_size())
            self._sector = int(self._h.get_bytes_per_sector() or 512)
        except Exception:
            self.close()
            raise

    def info(self) -> ImageInfo:
        return ImageInfo(self._path, self._size, self._fmt, self._sector)

    def read_at(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0:
            raise ValueError("offset and size must be non-negative")
        if self._h is None:
            raise ValueError("image is closed")
        size = min(size, max(0, self._size - offset))
        parts: list[bytes] = []
        with self._lock:  # pyewf has one file position per handle: seek + read must be atomic
            if size:
                self._h.seek_offset(offset, 0)
            while size > 0:
                buf = self._h.read_buffer(size)
                if not buf:
                    break
                parts.append(bytes(buf))
                size -= len(buf)
        return b"".join(parts)

    def stored_hashes(self) -> dict[str, str]:
        """Acquisition hashes stored in the image (best effort; empty if unavailable)."""
        getter = getattr(self._h, "get_hash_value", None)
        out: dict[str, str] = {}
        for algo, ident in _HASH_IDS.items():
            if getter is None:
                break
            try:
                value = getter(ident)
            except Exception:  # noqa: BLE001 - libewf raises when the value is absent
                continue
            if isinstance(value, str) and value.strip():
                out[algo] = value.strip().lower()
        return out

    def acquired(self) -> str:
        """Header "acquiry_date" as libewf formats it (ctime style, the acquiring host's local time)."""
        try:
            value = self._h.get_header_value("acquiry_date")
        except Exception:  # noqa: BLE001 - absent value
            return ""
        return value.strip()[:64] if isinstance(value, str) else ""

    def close(self) -> None:
        if self._h is not None:
            self._h.close()
            self._h = None

    def __enter__(self) -> EwfImage:
        return self

    def __exit__(self, et: type[BaseException] | None, ev: BaseException | None,
                 tb: TracebackType | None) -> None:
        self.close()
