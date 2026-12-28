"""E01/Ex01 (EWF) image source on top of libewf's pyewf. Read-only (SPEC 4.1)."""
import struct
import threading
import zlib
from contextlib import closing, suppress
from types import ModuleType, TracebackType
from typing import Any

from analizator.contracts.types import ImageInfo
from analizator.imageio.blob import Blob, FileBlob

EWF1 = b"EVF\x09\x0d\x0a\xff\x00"
EWF2 = b"EVF2\x0d\x0a\x81\x00"
LOGICAL = (b"LVF\x09\x0d\x0a\xff\x00", b"LEF2\x0d\x0a\x81\x00")
_HASH_IDS = {"md5": "MD5", "sha1": "SHA1"}


class EwfReadError(RuntimeError):
    """The requested range remains unreadable after retry."""


class EwfIncompleteSetError(ValueError):
    """The last supplied segment explicitly requires a successor."""


def _terminal_section(blob: Blob, fmt: str = "e01") -> str:
    """Recognize a terminal descriptor, without claiming integrity or guessing missing names."""
    if fmt in ("ex01", "lx01"):
        offset = blob.size - 64
        if offset < 32 or blob.pread(8, 0) != (EWF2 if fmt == "ex01" else LOGICAL[1]):
            return "unknown"
        desc = blob.pread(64, offset)
        if len(desc) != 64 or zlib.adler32(desc[:60]) != int.from_bytes(desc[60:], "little"):
            return "unknown"
        kind, flags, previous, data_size, descriptor_size, padding = struct.unpack_from("<IIQQII", desc)
        if (flags or (previous != 0 and not 32 <= previous < offset)
                or data_size or descriptor_size != 64 or padding):
            return "unknown"
        return {0x0D: "next", 0x0F: "done"}.get(kind, "unknown")
    offset = blob.size - 76
    if offset < 13 or blob.pread(8, 0) != (LOGICAL[0] if fmt == "l01" else EWF1):
        return "unknown"
    desc = blob.pread(76, offset)
    if (len(desc) != 76 or int.from_bytes(desc[16:24], "little") != offset
            or zlib.adler32(desc[:72]) != int.from_bytes(desc[72:], "little")):
        return "unknown"
    tag = desc[:16].rstrip(b"\0")
    return tag.decode("ascii") if tag in (b"next", b"done") else "unknown"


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

    def __init__(self, path: str | list[Blob], fmt: str = "e01", ewf: Any = None) -> None:
        self._ewf = ewf or load_pyewf()
        self._fmt = fmt
        self._lock = threading.Lock()
        self._path = path if isinstance(path, str) else "<ipc>"
        self._names = list(self._ewf.glob(path)) if isinstance(path, str) else []
        if isinstance(path, str) and not self._names:
            raise FileNotFoundError(path)
        self._blobs = [] if isinstance(path, str) else path
        self._check_segment_end()
        self._h: Any = self._open()
        try:
            self._size = int(self._h.get_media_size())
            self._sector = int(self._h.get_bytes_per_sector() or 512)
        except Exception:
            self.close()
            raise

    def _check_segment_end(self) -> None:
        if self._names:
            end = "unknown"
            with suppress(OSError), closing(FileBlob(self._names[-1], regular_only=True)) as last:
                end = _terminal_section(last, self._fmt)
        elif self._blobs:
            end = _terminal_section(self._blobs[-1], self._fmt)
        else:
            return
        if end == "next":
            raise EwfIncompleteSetError(
                f"{self._fmt.upper()}: incomplete segment set; last supplied file advertises "
                "a following segment. Supply all parts in the same folder and open the first one."
            )

    def _open(self) -> Any:
        handle = self._ewf.handle()
        if self._names:
            handle.open(self._names, mode="r")
        else:
            self._files = [BlobFile(b) for b in self._blobs]
            handle.open_file_objects(self._files, mode="r")
        return handle

    @staticmethod
    def _exact(handle: Any, offset: int, size: int) -> bytes:
        handle.seek_offset(offset, 0)
        parts: list[bytes] = []
        while size:
            data = handle.read_buffer(size)
            if not data or len(data) > size:
                raise OSError("incomplete EWF read")
            parts.append(bytes(data))
            size -= len(data)
        return b"".join(parts)

    def _retry(self, offset: int, size: int) -> bytes:
        # A failed libewf read can leave both the file pool and the decoder cursor
        # unusable. Reopen the same read-only sources, then read one aligned chunk
        # at a time. Never manufacture bytes for an unreadable range.
        pos = offset
        fresh = None
        try:
            fresh = self._open()
            if int(fresh.get_media_size()) != self._size:
                raise OSError("EWF media size changed")
            chunk = int(getattr(fresh, "get_chunk_size", lambda: 32768)() or 32768)
            if not 512 <= chunk <= 1 << 20:
                chunk = 32768
            parts: list[bytes] = []
            end = offset + size
            while pos < end:
                base = pos - pos % chunk
                buf = self._exact(fresh, base, min(chunk, self._size - base))
                parts.append(buf[pos - base:end - base])
                pos = base + len(buf)
        except (OSError, ValueError, RuntimeError) as exc:
            if fresh is not None:
                with suppress(OSError):
                    fresh.close()
            count = len(self._names) or len(self._blobs)
            detail = ""
            if self._blobs:
                with suppress(OSError, ValueError, AttributeError, RuntimeError):
                    last = self._blobs[-1]
                    detail = (f" {self._fmt.upper()} end={_terminal_section(last, self._fmt)}, "
                              f"last file={last.size} B, media={self._size} B.")
            raise EwfReadError(f"EWF read failed at offset {pos} ({pos:#x}), segments: {count}.{detail} "
                               f"Verify E01/Ex01 segments and image integrity. This is an image I/O error. "
                               f"{exc}") from exc
        with suppress(OSError):
            self._h.close()
        self._h = fresh
        return b"".join(parts)

    def info(self) -> ImageInfo:
        return ImageInfo(self._path, self._size, self._fmt, self._sector)

    def read_at(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0:
            raise ValueError("offset and size must be non-negative")
        if self._h is None:
            raise ValueError("image is closed")
        size = min(size, max(0, self._size - offset))
        if not size:
            return b""
        with self._lock:
            try:
                return self._exact(self._h, offset, size)
            except OSError:
                return self._retry(offset, size)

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
