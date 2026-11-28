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


class EwfImage:
    """Media data of an EWF image set (all segments found by pyewf.glob)."""

    def __init__(self, path: str, fmt: str = "e01", ewf: Any = None) -> None:
        self._ewf = ewf or load_pyewf()
        self._path, self._fmt = path, fmt
        names = list(self._ewf.glob(path))
        if not names:
            raise FileNotFoundError(path)
        self._lock = threading.Lock()
        self._h: Any = self._ewf.handle()
        self._h.open(names, mode="r")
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

    def close(self) -> None:
        if self._h is not None:
            self._h.close()
            self._h = None

    def __enter__(self) -> "EwfImage":
        return self

    def __exit__(self, et: type[BaseException] | None, ev: BaseException | None,
                 tb: TracebackType | None) -> None:
        self.close()
