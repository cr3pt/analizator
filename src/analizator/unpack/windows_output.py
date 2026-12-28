"""Handle-relative NTFS output in the trusted parent; no path lookup after anchoring."""
import ctypes
import os
import re
import secrets
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from ctypes import wintypes as w
from functools import cache
from pathlib import PureWindowsPath
from typing import Any

from analizator.unpack.names import UnsafeName, safe_parts

# NT I/O constants (ZwCreateFile / FILE_RENAME_INFORMATION). Python only loads
# the native bindings on Windows; portable tests can examine the path policy.
_DIRECTORY = 0x00000001
_NON_DIRECTORY = 0x00000040
_SYNCHRONOUS = 0x00000020
_OPEN_REPARSE = 0x00200000
_OBJ_CASE_INSENSITIVE = 0x40
_OBJ_DONT_REPARSE = 0x1000
_TRAVERSE = 0x20
_READ_ATTRIBUTES = 0x80
_READ_DATA = 0x01
_WRITE_DATA = 0x02
_WRITE_ATTRIBUTES = 0x100
_DELETE = 0x10000
_SYNC = 0x100000
_FILE_OPEN = 1
_FILE_CREATE = 2
_FILE_OPEN_IF = 3
_SHARE_RW = 3
_ATTRIBUTE_DIRECTORY = 0x10
_ATTRIBUTE_REPARSE = 0x400
_ATTRIBUTE_READONLY = 0x01
_INFO_ATTRIBUTES = 9  # Win32 FILE_INFO_BY_HANDLE_CLASS
_INFO_BASIC = 0
_INFO_DISPOSITION = 4
_NT_INFO_RENAME = 10
_INVALID_HANDLE = ctypes.c_void_p(-1).value


class _UnicodeString(ctypes.Structure):
    _fields_ = [("length", w.USHORT), ("maximum_length", w.USHORT), ("buffer", ctypes.c_void_p)]


class _ObjectAttributes(ctypes.Structure):
    _fields_ = [("length", w.ULONG), ("root", w.HANDLE), ("name", ctypes.POINTER(_UnicodeString)),
                ("flags", w.ULONG), ("security", ctypes.c_void_p), ("qos", ctypes.c_void_p)]


class _IoStatus(ctypes.Structure):
    _fields_ = [("status_or_pointer", ctypes.c_void_p), ("info", ctypes.c_size_t)]


class _Attributes(ctypes.Structure):
    _fields_ = [("attributes", w.DWORD), ("tag", w.DWORD)]


class _Basic(ctypes.Structure):
    _fields_ = [(name, ctypes.c_int64) for name in ("created", "access", "written", "changed")] + [
        ("attributes", w.DWORD)]


class _Rename(ctypes.Structure):
    _fields_ = [("flags", w.ULONG), ("root", w.HANDLE), ("name_length", w.ULONG), ("name", w.WCHAR * 1)]


@cache
def _native() -> tuple[Any, Any]:
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    nt = ctypes.WinDLL("ntdll")
    k.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, ctypes.c_void_p, w.DWORD, w.DWORD, w.HANDLE]
    k.CreateFileW.restype = w.HANDLE
    k.GetFileInformationByHandleEx.argtypes = [w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD]
    k.GetFileInformationByHandleEx.restype = w.BOOL
    k.SetFileInformationByHandle.argtypes = k.GetFileInformationByHandleEx.argtypes
    k.SetFileInformationByHandle.restype = w.BOOL
    k.GetDriveTypeW.argtypes, k.GetDriveTypeW.restype = [w.LPCWSTR], w.UINT
    k.GetVolumeInformationW.argtypes = [w.LPCWSTR, w.LPWSTR, w.DWORD, ctypes.c_void_p, ctypes.c_void_p,
                                      ctypes.c_void_p, w.LPWSTR, w.DWORD]
    k.GetVolumeInformationW.restype = w.BOOL
    k.CloseHandle.argtypes, k.CloseHandle.restype = [w.HANDLE], w.BOOL
    nt.NtCreateFile.argtypes = [ctypes.POINTER(w.HANDLE), w.ULONG, ctypes.POINTER(_ObjectAttributes),
                               ctypes.POINTER(_IoStatus), ctypes.c_void_p, w.ULONG, w.ULONG, w.ULONG,
                               w.ULONG, ctypes.c_void_p, w.ULONG]
    nt.NtCreateFile.restype = w.LONG
    nt.NtSetInformationFile.argtypes = [w.HANDLE, ctypes.POINTER(_IoStatus), ctypes.c_void_p, w.ULONG, w.ULONG]
    nt.NtSetInformationFile.restype = w.LONG
    nt.RtlNtStatusToDosError.argtypes, nt.RtlNtStatusToDosError.restype = [w.LONG], w.ULONG
    return k, nt


def _check_status(status: int) -> None:
    if status < 0:
        raise ctypes.WinError(_native()[1].RtlNtStatusToDosError(status))


def _output_chain(path: str) -> tuple[PureWindowsPath, ...]:
    p = PureWindowsPath(path)
    if not p.is_absolute() or not re.fullmatch(r"[a-zA-Z]:", p.drive):
        raise UnsafeName("Windows unpack requires an absolute local drive path")
    current = PureWindowsPath(p.anchor)
    chain = [current]
    for part in p.parts[1:]:
        _component(part)
        current /= part
        chain.append(current)
    return tuple(chain)


def _component(name: str) -> None:
    if safe_parts(name) != (name,):
        raise UnsafeName("invalid Windows output component")


def _close(handle: int) -> None:
    _native()[0].CloseHandle(handle)


def _check_directory(handle: int) -> None:
    info = _Attributes()
    k = _native()[0]
    if not k.GetFileInformationByHandleEx(handle, _INFO_ATTRIBUTES, ctypes.byref(info), ctypes.sizeof(info)):
        raise ctypes.WinError(ctypes.get_last_error())
    if not info.attributes & _ATTRIBUTE_DIRECTORY or info.attributes & _ATTRIBUTE_REPARSE:
        raise UnsafeName("Windows output must be a directory without reparse points")


def _open_drive(anchor: str) -> int:
    k = _native()[0]
    name = ctypes.create_unicode_buffer(32)
    if k.GetDriveTypeW(anchor) not in (2, 3):
        raise UnsafeName("Windows unpack requires a local NTFS destination")
    if not k.GetVolumeInformationW(anchor, None, 0, None, None, None, name, len(name)):
        raise ctypes.WinError(ctypes.get_last_error())
    if name.value.casefold() != "ntfs":
        raise UnsafeName("Windows unpack requires a local NTFS destination")
    h = k.CreateFileW(anchor, _TRAVERSE | _READ_ATTRIBUTES, _SHARE_RW, None, 3, 0x02200000, None)
    if h in (None, _INVALID_HANDLE):
        raise ctypes.WinError(ctypes.get_last_error())
    return h


def _open_relative(parent: int, name: str, *, directory: bool, create: bool, read: bool = False,
                   exclusive: bool = False) -> int:
    _component(name)
    if exclusive and not (directory and create):
        raise ValueError("exclusive opens require a new directory")
    if read and (directory or create):
        raise ValueError("read opens an existing file only")
    raw = name.encode("utf-16-le")
    chars = ctypes.create_string_buffer(raw + b"\0\0")
    counted = _UnicodeString(len(raw), len(raw) + 2, ctypes.addressof(chars))
    attrs = _ObjectAttributes(
        ctypes.sizeof(_ObjectAttributes), parent, ctypes.pointer(counted),
        _OBJ_CASE_INSENSITIVE | _OBJ_DONT_REPARSE, None, None,
    )
    status = _IoStatus()
    handle = w.HANDLE()
    options = _OPEN_REPARSE | _SYNCHRONOUS | (_DIRECTORY if directory else _NON_DIRECTORY)
    access = _READ_ATTRIBUTES | _SYNC
    access |= _TRAVERSE if directory else _READ_DATA if read else _WRITE_DATA | _WRITE_ATTRIBUTES | _DELETE
    share = _SHARE_RW if directory else 1 if read else 0  # permit other readers; exclude writers and deletes
    disposition = (_FILE_CREATE if exclusive else _FILE_OPEN_IF if create else _FILE_OPEN) if directory else (
        _FILE_OPEN if read else _FILE_CREATE)
    _check_status(_native()[1].NtCreateFile(
        ctypes.byref(handle), access, ctypes.byref(attrs), ctypes.byref(status),
        None, 0, share, disposition, options, None, 0,
    ))
    return handle.value


@contextmanager
def pin_output(path: str) -> Iterator[int]:
    """Anchor a local drive, then walk each remaining component by directory handle."""
    chain = _output_chain(path)
    with ExitStack() as stack:
        handle = _open_drive(chain[0].anchor)
        stack.callback(_close, handle)
        _check_directory(handle)
        for directory in chain[1:]:
            handle = _open_relative(handle, directory.name, directory=True, create=False)
            stack.callback(_close, handle)
            _check_directory(handle)
        yield handle


@contextmanager
def reserve_directory(root: int, name: str) -> Iterator[int]:
    """Create one missing child directory exclusively, pinning it without sharing delete."""
    handle = _open_relative(root, name, directory=True, create=True, exclusive=True)
    try:
        _check_directory(handle)
        yield handle
    finally:
        _close(handle)


@contextmanager
def open_input(root: int, name: str) -> Iterator[int]:
    """Open one existing file relative to an anchored local NTFS directory."""
    import msvcrt

    handle = _open_relative(root, name, directory=False, create=False, read=True)
    try:
        info = _Attributes()
        k = _native()[0]
        if not k.GetFileInformationByHandleEx(handle, _INFO_ATTRIBUTES, ctypes.byref(info), ctypes.sizeof(info)):
            raise ctypes.WinError(ctypes.get_last_error())
        if info.attributes & (_ATTRIBUTE_DIRECTORY | _ATTRIBUTE_REPARSE):
            raise UnsafeName("Windows input must be a regular file without reparse points")
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except BaseException:
        _close(handle)
        raise
    try:
        yield fd
    finally:
        os.close(fd)


def _set_info(handle: int, index: int, info: Any) -> None:
    if not _native()[0].SetFileInformationByHandle(handle, index, ctypes.byref(info), ctypes.sizeof(info)):
        raise ctypes.WinError(ctypes.get_last_error())


def _publish(handle: int, parent: int, name: str) -> None:
    raw = name.encode("utf-16-le")
    length = max(ctypes.sizeof(_Rename), _Rename.name.offset + len(raw) + ctypes.sizeof(w.WCHAR))
    packet = ctypes.create_string_buffer(length)
    info = _Rename.from_buffer(packet)
    info.flags = 0  # Do not replace an existing name (also races safely).
    info.root = parent
    info.name_length = len(raw)
    ctypes.memmove(ctypes.addressof(packet) + _Rename.name.offset, raw, len(raw))
    result = _IoStatus()
    _check_status(_native()[1].NtSetInformationFile(
        handle, ctypes.byref(result), packet, length, _NT_INFO_RENAME,
    ))


class StagedFile:
    def __init__(self, fd: int, handle: int, parent: int, name: str) -> None:
        self.fd, self.handle, self.parent, self.name = fd, handle, parent, name
        self.published = False

    def commit(self) -> None:
        os.fsync(self.fd)
        _publish(self.handle, self.parent, self.name)
        _set_info(self.handle, _INFO_BASIC, _Basic(0, 0, 0, 0, _ATTRIBUTE_READONLY))
        self.published = True

    def close(self) -> None:
        try:
            if not self.published:
                # Delete precisely the opened object, not whatever is now at its former name.
                _set_info(self.handle, _INFO_DISPOSITION, w.BOOL(True))
        finally:
            os.close(self.fd)


@contextmanager
def stage_output(root: int, parts: tuple[str, ...]) -> Iterator[StagedFile]:
    import msvcrt

    if not parts:
        raise UnsafeName("missing Windows output filename")
    for part in parts:
        _component(part)
    with ExitStack() as stack:
        parent = root
        for part in parts[:-1]:
            parent = _open_relative(parent, part, directory=True, create=True)
            stack.callback(_close, parent)
            _check_directory(parent)
        temporary = ".unpack-" + secrets.token_hex(16) + ".tmp"
        handle = _open_relative(parent, temporary, directory=False, create=True)
        try:
            fd = msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY)
        except BaseException:
            try:
                _set_info(handle, _INFO_DISPOSITION, w.BOOL(True))
            finally:
                _close(handle)
            raise
        staged = StagedFile(fd, handle, parent, parts[-1])
        try:
            yield staged
        finally:
            staged.close()
