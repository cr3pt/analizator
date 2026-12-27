# FILE: src/analizator/unpack/members.py
"""Archive members, decoded INSIDE the sandboxed worker (T-048).

iter_members() turns a seekable file object holding the archive into Member records. Single
compressed streams (gzip, bzip2, xz, zstd, lz4) holding a tar are unpacked as that tar; any other
stream is one member with name None (the parent names it after the archive). Only regular files
are unpacked: directories are implied by paths, links and devices are skipped with a reason.
RAR and 7z come from the host's libarchive (unpack.libarchive), 7z preferably from py7zr (unpack.sevenzip).
"""
import io
import stat
import tarfile
import zipfile
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import IO, Any

STREAM_FORMATS = ("gzip", "bzip2", "xz", "zstd", "lz4")
FORMATS = (*STREAM_FORMATS, "tar", "zip", "7z", "rar")
TAR_HEAD = 512


class PasswordError(ValueError):
    """code: 'password-required' or 'wrong-password' (the parent asks the examiner again)."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


@dataclass(slots=True)
class Member:
    name: str | None  # None: the single decompressed stream
    size: int | None = None
    mtime: int | None = None  # Unix seconds, as stored in the archive
    stream: IO[bytes] | None = None
    skip: str | None = None  # reason the member is not unpacked


class _Chained(io.RawIOBase):
    """Bytes already read (the tar probe) followed by the rest of the stream."""

    def __init__(self, head: bytes, rest: IO[bytes]) -> None:
        self._head, self._rest = head, rest

    def readable(self) -> bool:
        return True

    def readinto(self, buf: Any) -> int:
        view = memoryview(buf).cast("B")
        if self._head:
            n = min(len(view), len(self._head))
            view[:n], self._head = self._head[:n], self._head[n:]
            return n
        data = self._rest.read(len(view))
        view[: len(data)] = data
        return len(data)


def _decompressor(fh: IO[bytes], fmt: str) -> Any:
    if fmt == "gzip":
        import gzip
        return gzip.GzipFile(fileobj=fh, mode="rb")
    if fmt == "bzip2":
        import bz2
        return bz2.BZ2File(fh)
    if fmt == "xz":
        import lzma
        return lzma.LZMAFile(fh)
    if fmt == "zstd":
        from compression import zstd
        return zstd.ZstdFile(fh)
    try:
        import lz4.frame  # type: ignore[import-untyped,import-not-found,unused-ignore]
    except ImportError as exc:
        raise ValueError("lz4 archives need the lz4 package; decompress with lz4 -d instead") from exc
    return lz4.frame.LZ4FrameFile(fh)  # type: ignore[no-any-return,unused-ignore]


def _is_tar(head: bytes) -> bool:
    return len(head) == TAR_HEAD and head[257:262] == b"ustar"


def _tar(fh: IO[bytes], directory: Callable[[str], None] | None = None) -> Iterator[Member]:
    with tarfile.open(fileobj=fh, mode="r|") as tf:  # stream mode: one pass, no seeking
        for ti in tf:
            if ti.isreg():
                yield Member(ti.name, ti.size, int(ti.mtime), tf.extractfile(ti))
            elif ti.isdir():
                if directory is not None:
                    directory(ti.name)
            else:
                kind = "link" if ti.issym() or ti.islnk() else "special file"
                yield Member(ti.name, skip=f"{kind}: not unpacked")


def _zip_open(fh: IO[bytes], password: str | None) -> zipfile.ZipFile:
    try:
        import pyzipper  # AES (WinZip) as well as ZipCrypto
        zf: zipfile.ZipFile = pyzipper.AESZipFile(fh)
    except ImportError:
        zf = zipfile.ZipFile(fh)
    if password is not None:
        zf.setpassword(password.encode("utf-8"))
    return zf


def _zip_member(zf: zipfile.ZipFile, info: zipfile.ZipInfo) -> Member:
    mode = info.external_attr >> 16
    if stat.S_ISLNK(mode):
        return Member(info.filename, skip="link: not unpacked")
    mtime = None
    try:
        import calendar
        mtime = calendar.timegm((*info.date_time, 0, 0, 0))
    except (OverflowError, ValueError):
        pass
    try:
        stream = zf.open(info)
    except RuntimeError as exc:  # zipfile reports password problems as RuntimeError
        text = str(exc).lower()
        if "password required" in text or "requires a password" in text:
            raise PasswordError("password-required", "the archive is encrypted: give its password") from exc
        if "bad password" in text:
            raise PasswordError("wrong-password", "the password does not open the archive") from exc
        raise
    except NotImplementedError as exc:
        return Member(info.filename, skip=f"unsupported: {exc}")
    return Member(info.filename, info.file_size, mtime, stream)


def _zip(fh: IO[bytes], password: str | None) -> Iterator[Member]:
    with _zip_open(fh, password) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            yield _zip_member(zf, info)


def iter_members(fh: IO[bytes], fmt: str, password: str | None = None, *,
                 directory: Callable[[str], None] | None = None) -> Iterator[Member]:
    if fmt not in FORMATS:
        raise ValueError(f"unknown archive format {fmt!r}")
    if fmt == "zip":
        yield from _zip(fh, password)
        return
    if fmt == "tar":
        yield from _tar(fh, directory)
        return
    if fmt in ("7z", "rar"):  # 7z with py7zr goes through unpack.sevenzip (push model) instead
        from analizator.unpack import libarchive

        yield from libarchive.iter_members(fh, fmt)
        return
    stream = _decompressor(fh, fmt)
    head = stream.read(TAR_HEAD)
    rest = io.BufferedReader(_Chained(head, stream), 1 << 20)
    if _is_tar(head):
        yield from _tar(rest, directory)  # type: ignore[arg-type]
    else:
        yield Member(None, stream=rest)  # type: ignore[arg-type]
