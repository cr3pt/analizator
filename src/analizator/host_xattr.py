# FILE: src/analizator/host_xattr.py
"""Extended attributes of files on the HOST (logical collection, T-013d), on Linux and macOS.

Python's os.listxattr/getxattr/setxattr exist only on Linux. On macOS (where com.apple.quarantine,
kMDItemWhereFroms and resource forks live in xattrs) the libc calls are used through ctypes,
always with XATTR_NOFOLLOW so a symlink is never followed.
"""
import ctypes
import ctypes.util
import os
import sys

XATTR_NOFOLLOW = 0x0001  # <sys/xattr.h> on macOS


def _libc() -> ctypes.CDLL:
    lib = ctypes.CDLL(ctypes.util.find_library("c") or None, use_errno=True)
    lib.listxattr.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int]
    lib.listxattr.restype = ctypes.c_ssize_t
    lib.getxattr.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t,
                             ctypes.c_uint32, ctypes.c_int]
    lib.getxattr.restype = ctypes.c_ssize_t
    lib.setxattr.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t,
                             ctypes.c_uint32, ctypes.c_int]
    lib.setxattr.restype = ctypes.c_int
    return lib


def _err(path: str) -> OSError:
    e = ctypes.get_errno()
    return OSError(e, os.strerror(e), path)


def _darwin_list(lib: ctypes.CDLL, path: bytes, p: str) -> list[str]:
    n = lib.listxattr(path, None, 0, XATTR_NOFOLLOW)
    if n < 0:
        raise _err(p)
    if n == 0:
        return []
    buf = ctypes.create_string_buffer(n)
    n = lib.listxattr(path, buf, n, XATTR_NOFOLLOW)
    if n < 0:
        raise _err(p)
    return [x.decode("utf-8", "surrogateescape") for x in buf.raw[:n].split(b"\0") if x]


def _darwin_get(lib: ctypes.CDLL, path: bytes, name: str, p: str) -> bytes:
    key = name.encode("utf-8", "surrogateescape")
    n = lib.getxattr(path, key, None, 0, 0, XATTR_NOFOLLOW)
    if n < 0:
        raise _err(p)
    buf = ctypes.create_string_buffer(max(n, 1))
    n = lib.getxattr(path, key, buf, n, 0, XATTR_NOFOLLOW)
    if n < 0:
        raise _err(p)
    return buf.raw[:n]


def read_xattrs(path: str, max_value: int, platform: str = sys.platform) -> dict[str, bytes]:
    """name -> value of every xattr of `path` (not following symlinks); values over max_value skipped."""
    out: dict[str, bytes] = {}
    if hasattr(os, "listxattr"):
        for name in os.listxattr(path, follow_symlinks=False):
            value = os.getxattr(path, name, follow_symlinks=False)
            if len(value) <= max_value:
                out[name] = value
        return out
    if platform != "darwin":
        return out
    lib, raw = _libc(), os.fsencode(path)
    for name in _darwin_list(lib, raw, path):
        value = _darwin_get(lib, raw, name, path)
        if len(value) <= max_value:
            out[name] = value
    return out


def set_xattr(path: str, name: str, value: bytes) -> None:
    """For tests and fixtures only (the tool never writes evidence)."""
    if hasattr(os, "setxattr"):
        os.setxattr(path, name, value, follow_symlinks=False)
        return
    lib = _libc()
    if lib.setxattr(os.fsencode(path), name.encode(), value, len(value), 0, XATTR_NOFOLLOW) != 0:
        raise _err(path)
