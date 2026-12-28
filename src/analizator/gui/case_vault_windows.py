"""Read-only verification of an existing local NTFS BitLocker destination.

The optional UAC prompt is for a fixed, system PowerShell query, not for launching
Analizator or executing a script from the case, project, or user's search path.
"""
import base64
import ctypes
import re
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from ctypes import wintypes as w
from functools import cache
from pathlib import Path, PureWindowsPath
from typing import Any

from analizator.unpack.windows_output import pin_output, reserve_directory

_ROOT = re.compile(r"[A-Za-z]:\\")
_GUID = re.compile(r"\\\\\?\\Volume\{[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}\}\\")
_VERIFIED, _NOT_PROTECTED, _UNAVAILABLE = 40, 41, 42
_TIMEOUT = 30


class _ShellExecuteInfo(ctypes.Structure):
    _fields_ = [
        ("size", w.DWORD), ("mask", w.ULONG), ("hwnd", w.HWND),
        ("verb", w.LPCWSTR), ("file", w.LPCWSTR), ("parameters", w.LPCWSTR),
        ("directory", w.LPCWSTR), ("show", ctypes.c_int), ("instance", w.HINSTANCE),
        ("id_list", ctypes.c_void_p), ("class_name", w.LPCWSTR), ("hkey", w.HKEY),
        ("hotkey", w.DWORD), ("icon_or_monitor", w.HANDLE), ("process", w.HANDLE),
    ]


@cache
def _native() -> tuple[Any, Any]:
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    s = ctypes.WinDLL("shell32", use_last_error=True)
    k.GetFinalPathNameByHandleW.argtypes = [w.HANDLE, w.LPWSTR, w.DWORD, w.DWORD]
    k.GetFinalPathNameByHandleW.restype = w.DWORD
    k.GetSystemDirectoryW.argtypes, k.GetSystemDirectoryW.restype = [w.LPWSTR, w.UINT], w.UINT
    k.WaitForSingleObject.argtypes, k.WaitForSingleObject.restype = [w.HANDLE, w.DWORD], w.DWORD
    k.GetExitCodeProcess.argtypes = [w.HANDLE, ctypes.POINTER(w.DWORD)]
    k.GetExitCodeProcess.restype = w.BOOL
    k.CloseHandle.argtypes, k.CloseHandle.restype = [w.HANDLE], w.BOOL
    s.IsUserAnAdmin.argtypes, s.IsUserAnAdmin.restype = [], w.BOOL
    s.ShellExecuteExW.argtypes, s.ShellExecuteExW.restype = [ctypes.POINTER(_ShellExecuteInfo)], w.BOOL
    return k, s


def elevated() -> bool:
    return bool(_native()[1].IsUserAnAdmin())


def is_drive_root(path: object) -> bool:
    return isinstance(path, str) and _ROOT.fullmatch(path) is not None


def _volume_id(handle: int) -> str:
    buff = ctypes.create_unicode_buffer(128)
    length = _native()[0].GetFinalPathNameByHandleW(handle, buff, len(buff), 1)  # VOLUME_NAME_GUID
    if not 0 < length < len(buff) or not _GUID.fullmatch(buff.value):
        raise ValueError("Choose the root of a local NTFS drive, not a mapped folder.")
    return buff.value.casefold()


def _query(volume_id: str) -> str:
    # Validate before interpolation; this is the only variable in the elevated command.
    if not _GUID.fullmatch(volume_id.replace("volume{", "Volume{")):
        raise ValueError("Invalid Windows volume identity.")
    return rf"""
$ErrorActionPreference = 'Stop'
try {{
  Import-Module ([IO.Path]::Combine($PSHOME, 'Modules', 'CimCmdlets', 'CimCmdlets.psd1')) -ErrorAction Stop
  $v = $null
  foreach ($item in (CimCmdlets\Get-CimInstance -Namespace 'root/CIMV2/Security/MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume)) {{
    if ($item.DeviceID -eq '{volume_id}') {{
      if ($null -ne $v) {{ exit {_UNAVAILABLE} }}
      $v = $item
    }}
  }}
  if ($null -eq $v) {{ exit {_NOT_PROTECTED} }}
  $state = CimCmdlets\Invoke-CimMethod -InputObject $v -MethodName GetProtectionStatus
  $conversion = CimCmdlets\Invoke-CimMethod -InputObject $v -MethodName GetConversionStatus
  $lock = CimCmdlets\Invoke-CimMethod -InputObject $v -MethodName GetLockStatus
  if ($state.ReturnValue -ne 0 -or $conversion.ReturnValue -ne 0 -or $lock.ReturnValue -ne 0) {{ exit {_UNAVAILABLE} }}
  if ($state.ProtectionStatus -eq 1 -and $conversion.ConversionStatus -eq 1 -and
      $conversion.EncryptionPercentage -eq 100 -and $lock.LockStatus -eq 0) {{ exit {_VERIFIED} }}
  exit {_NOT_PROTECTED}
}} catch {{ exit {_UNAVAILABLE} }}
"""


def _powershell() -> tuple[str, str]:
    buff = ctypes.create_unicode_buffer(512)
    length = _native()[0].GetSystemDirectoryW(buff, len(buff))
    if not 0 < length < len(buff):
        raise ValueError("Cannot locate Windows system PowerShell.")
    system = PureWindowsPath(buff.value)
    if not system.is_absolute() or not re.fullmatch(r"[A-Za-z]:", system.drive):
        raise ValueError("Cannot locate Windows system PowerShell.")
    return str(system / "WindowsPowerShell" / "v1.0" / "powershell.exe"), str(system)


def _query_elevated(exe: str, cwd: str, args: tuple[str, ...]) -> int:
    k, s = _native()
    info = _ShellExecuteInfo()
    info.size = ctypes.sizeof(info)
    info.mask = 0x0040 | 0x0100 | 0x0400  # NOCLOSEPROCESS, NOASYNC, FLAG_NO_UI
    info.verb = "runas"
    info.file, info.directory = exe, cwd
    info.parameters = subprocess.list2cmdline(args)
    info.show = 0  # hide the query window, not the OS consent prompt
    if not s.ShellExecuteExW(ctypes.byref(info)) or not info.process:
        if ctypes.get_last_error() == 1223:  # ERROR_CANCELLED
            raise ValueError("BitLocker verification was cancelled.") from None
        raise ValueError("Cannot verify BitLocker protection with Windows.") from None
    try:
        # Never change protection or terminate a system process. A timed-out
        # helper can only finish its fixed, read-only CIM query.
        if k.WaitForSingleObject(info.process, _TIMEOUT * 1000) != 0:
            raise ValueError("BitLocker verification did not finish in time.")
        code = w.DWORD()
        if not k.GetExitCodeProcess(info.process, ctypes.byref(code)):
            raise ValueError("Cannot verify BitLocker protection with Windows.")
        return code.value
    finally:
        k.CloseHandle(info.process)


def _verify(volume_id: str, *, allow_elevation: bool) -> None:
    exe, cwd = _powershell()
    command = base64.b64encode(_query(volume_id).encode("utf-16-le")).decode("ascii")
    args = ("-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", command)
    try:
        result = subprocess.run(
            [exe, *args], cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, check=False, timeout=_TIMEOUT, creationflags=0x08000000,
        ).returncode
    except (OSError, subprocess.SubprocessError):
        raise ValueError("Cannot verify BitLocker protection with Windows.") from None
    if result == _UNAVAILABLE and allow_elevation:
        result = _query_elevated(exe, cwd, args)
    if result == _VERIFIED:
        return
    if result == _NOT_PROTECTED:
        raise ValueError("Choose a fully encrypted, unlocked NTFS drive with BitLocker protection on.")
    raise ValueError("Cannot verify BitLocker protection with Windows.")


def attachment(root: Path) -> str:
    if not is_drive_root(str(root)):
        raise ValueError("Choose the root of a local NTFS drive, not a mapped folder.")
    with pin_output(str(root)) as handle:
        volume_id = _volume_id(handle)
        _verify(volume_id, allow_elevation=True)
        return volume_id


@contextmanager
def prepare(root: Path, case: Path, volume_id: str, expected: tuple[int, int]) -> Iterator[tuple[int, int]]:
    if elevated():
        raise ValueError("This option requires a supported platform and must not run as administrator.")
    with pin_output(str(root)) as handle:
        if _volume_id(handle) != volume_id:
            raise ValueError("The encrypted volume changed. Select it again.")
        _verify(volume_id, allow_elevation=True)
        current = root.lstat()
        if (current.st_dev, current.st_ino) != expected:
            raise ValueError("The encrypted volume changed. Select it again.")
        with reserve_directory(handle, case.name):
            # Also make sure the visible drive mapping still leads to the pinned
            # root, not merely to a directory with the same leaf name.
            with pin_output(str(root)) as visible:
                if _volume_id(visible) != volume_id:
                    raise ValueError("The encrypted volume changed. Select it again.")
                current, reserved = root.lstat(), case.lstat()
                if (current.st_dev, current.st_ino) != expected or reserved.st_dev != expected[0]:
                    raise ValueError("The encrypted volume changed. Select it again.")
                yield reserved.st_dev, reserved.st_ino
