# FILE: src/analizator/unpack/libarchive.py
"""RAR (v4, v5) and 7z members through the HOST's libarchive (ctypes), inside the sandboxed worker (T-048b).

libarchive ships with macOS (/usr/lib/libarchive.2.dylib) and every Linux distribution; on Windows
it is found only if installed (or $ANALIZATOR_LIBARCHIVE). It never decrypts RAR or 7z: encrypted
members are reported, not guessed at. The archive bytes come from a seekable file object (the
parent serves them over IPC), through read/seek/skip callbacks; nothing touches the disk.
"""
import ctypes
import ctypes.util
import io
import os
import sys
from collections.abc import Iterator
from typing import IO, Any

from analizator.unpack.members import Member

LIB_ENV = "ANALIZATOR_LIBARCHIVE"
OK, EOF, WARN, FAILED = 0, 1, -20, -25
AE_IFMT, AE_IFREG, AE_IFDIR = 0o170000, 0o100000, 0o040000
BLOCK = 1 << 20
_CANDIDATES = {
    "darwin": ("/opt/homebrew/opt/libarchive/lib/libarchive.13.dylib", "/usr/local/opt/libarchive/lib/libarchive.13.dylib",
               "/usr/lib/libarchive.2.dylib"),  # system copy lives in the dyld cache: no file, dlopen works
    "linux": ("libarchive.so.13",),  # the dynamic loader searches the system directories
    "win32": ("archive.dll", "libarchive.dll"),
}
READ_CB = ctypes.CFUNCTYPE(ctypes.c_ssize_t, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))
SEEK_CB = ctypes.CFUNCTYPE(ctypes.c_int64, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int64, ctypes.c_int)
SKIP_CB = ctypes.CFUNCTYPE(ctypes.c_int64, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int64)


class LibarchiveUnavailable(ValueError):
    pass


def _sig(lib: Any) -> Any:
    vp, i, i64, cp = ctypes.c_void_p, ctypes.c_int, ctypes.c_int64, ctypes.c_char_p
    for name, res, args in (
        ("archive_read_new", vp, []), ("archive_read_free", i, [vp]),
        ("archive_read_support_format_rar", i, [vp]), ("archive_read_support_format_rar5", i, [vp]),
        ("archive_read_support_format_7zip", i, [vp]), ("archive_read_support_filter_all", i, [vp]),
        ("archive_read_set_read_callback", i, [vp, READ_CB]), ("archive_read_set_seek_callback", i, [vp, SEEK_CB]),
        ("archive_read_set_skip_callback", i, [vp, SKIP_CB]), ("archive_read_open1", i, [vp]),
        ("archive_read_set_callback_data", i, [vp, vp]),
        ("archive_read_next_header", i, [vp, ctypes.POINTER(vp)]),
        ("archive_read_data", ctypes.c_ssize_t, [vp, vp, ctypes.c_size_t]), ("archive_error_string", cp, [vp]),
        ("archive_entry_pathname_utf8", cp, [vp]), ("archive_entry_pathname", cp, [vp]),
        ("archive_entry_size", i64, [vp]), ("archive_entry_size_is_set", i, [vp]),
        ("archive_entry_mtime", ctypes.c_longlong, [vp]), ("archive_entry_mtime_is_set", i, [vp]),
        ("archive_entry_filetype", ctypes.c_uint, [vp]), ("archive_entry_is_encrypted", i, [vp]),
        ("archive_entry_symlink", cp, [vp]), ("archive_entry_hardlink", cp, [vp]),
    ):
        fn = getattr(lib, name)
        fn.restype, fn.argtypes = res, args
    return lib


def load() -> Any:
    """The host's libarchive with prototypes set; LibarchiveUnavailable if none."""
    key = "linux" if sys.platform.startswith("linux") else sys.platform
    names = [os.environ[LIB_ENV]] if os.environ.get(LIB_ENV) else list(_CANDIDATES.get(key, ()))
    for name in names:
        try:
            return _sig(ctypes.CDLL(name))
        except (OSError, AttributeError):
            continue
    raise LibarchiveUnavailable("RAR and 7z need libarchive (macOS and Linux ship it; on Windows install it "
                                f"or set {LIB_ENV}), or extract the archive with 7-Zip and open the result")


class _Reader:
    """Callbacks over the archive file object; keeps the last block alive while libarchive uses it."""

    def __init__(self, fh: IO[bytes]) -> None:
        self.fh, self.buf = fh, ctypes.create_string_buffer(BLOCK)
        self.read_cb, self.seek_cb, self.skip_cb = READ_CB(self._read), SEEK_CB(self._seek), SKIP_CB(self._skip)

    def _read(self, _a: Any, _d: Any, out: Any) -> int:
        try:
            data = self.fh.read(BLOCK)
        except (OSError, ValueError):
            return -1
        ctypes.memmove(self.buf, data, len(data))
        out[0] = ctypes.cast(self.buf, ctypes.c_void_p)
        return len(data)

    def _seek(self, _a: Any, _d: Any, off: int, whence: int) -> int:
        try:
            return self.fh.seek(off, whence)
        except (OSError, ValueError):
            return -1

    def _skip(self, _a: Any, _d: Any, n: int) -> int:
        try:
            pos = self.fh.tell()
            return self.fh.seek(pos + n) - pos
        except (OSError, ValueError):
            return 0


class _Data(io.RawIOBase):
    """Current member's bytes via archive_read_data; an error raises OSError with libarchive's text."""

    def __init__(self, lib: Any, a: Any) -> None:
        self._lib, self._a = lib, a

    def readable(self) -> bool:
        return True

    def readinto(self, buf: Any) -> int:
        view = memoryview(buf).cast("B")
        tmp = (ctypes.c_char * len(view)).from_buffer(view)
        n = self._lib.archive_read_data(self._a, tmp, len(view))
        if n < 0:
            raise OSError(_err(self._lib, self._a))
        return int(n)


def _err(lib: Any, a: Any) -> str:
    msg = lib.archive_error_string(a)
    return msg.decode("utf-8", "replace") if msg else "libarchive error"


def _name(lib: Any, e: Any) -> str | None:
    raw = lib.archive_entry_pathname_utf8(e) or lib.archive_entry_pathname(e)
    return raw.decode("utf-8", "surrogateescape") if raw else None


def _member(lib: Any, a: Any, e: Any) -> Member:
    name = _name(lib, e) or "unnamed"
    ftype = lib.archive_entry_filetype(e) & AE_IFMT
    if lib.archive_entry_symlink(e) or lib.archive_entry_hardlink(e):
        return Member(name, skip="link: not unpacked")
    if ftype != AE_IFREG:
        return Member(name, skip="directory" if ftype == AE_IFDIR else "special file: not unpacked")
    if lib.archive_entry_is_encrypted(e) > 0:
        return Member(name, skip="encrypted: libarchive cannot decrypt RAR/7z; extract with 7-Zip or unrar")
    size = int(lib.archive_entry_size(e)) if lib.archive_entry_size_is_set(e) else None
    mtime = int(lib.archive_entry_mtime(e)) if lib.archive_entry_mtime_is_set(e) else None
    return Member(name, size, mtime, io.BufferedReader(_Data(lib, a), BLOCK))


def iter_members(fh: IO[bytes], fmt: str, lib: Any | None = None) -> Iterator[Member]:
    lib = lib or load()
    a = lib.archive_read_new()
    if not a:
        raise MemoryError("archive_read_new failed")
    rd = _Reader(fh)
    try:
        if fmt == "rar":
            lib.archive_read_support_format_rar(a)
            lib.archive_read_support_format_rar5(a)
        else:
            lib.archive_read_support_format_7zip(a)
        lib.archive_read_set_read_callback(a, rd.read_cb)
        lib.archive_read_set_seek_callback(a, rd.seek_cb)
        lib.archive_read_set_skip_callback(a, rd.skip_cb)
        lib.archive_read_set_callback_data(a, None)  # allocates the data set archive_read_open1 indexes
        if lib.archive_read_open1(a) != OK:
            raise ValueError(f"cannot open the {fmt} archive: {_err(lib, a)}")
        entry = ctypes.c_void_p()
        while True:
            r = lib.archive_read_next_header(a, ctypes.byref(entry))
            if r == EOF:
                return
            if r < WARN:
                raise ValueError(f"{fmt} archive: {_err(lib, a)}")
            m = _member(lib, a, entry)
            if m.skip != "directory":
                yield m
    finally:
        lib.archive_read_free(a)
