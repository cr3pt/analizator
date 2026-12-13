# FILE: src/analizator/worker/win/appcontainer.py
"""AppContainer profile and file access for the worker (T-012e3b). Import only on win32.

One fixed profile (PROFILE) gives a stable SID, so read grants on the Python runtime are made
once per install. The profile has NO capabilities: no network (internetClient, loopback), no
user libraries. AppContainer tokens run at Low integrity, so the only writable place is the
profile's own folder (low label); per-run directories are created under it.
"""
import ctypes
import os
import sys
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from ctypes import wintypes as w

from analizator.worker.win import winapi as k

PROFILE = "analizator.worker"
ALL_APP_PACKAGES = "S-1-15-2-1"
READ_EXEC = k.FILE_GENERIC_READ | k.FILE_GENERIC_EXECUTE


@contextmanager
def profile_sid() -> Iterator[int]:
    """SID of PROFILE (created on first use); freed on exit."""
    sid = k.PSID()
    hr = k.userenv.CreateAppContainerProfile(
        PROFILE, "analizator worker", "Sandbox for evidence parsers (no capabilities)", None, 0,
        ctypes.byref(sid))
    if hr == k.HRESULT_ALREADY_EXISTS:
        hr = k.userenv.DeriveAppContainerSidFromAppContainerName(PROFILE, ctypes.byref(sid))
    k.check_hr(hr, "AppContainer profile")
    try:
        yield int(sid.value or 0)
    finally:
        k.advapi32.FreeSid(sid)


def sid_string(sid: int) -> str:
    out = ctypes.c_void_p()
    k.check(k.advapi32.ConvertSidToStringSidW(sid, ctypes.byref(out)), "ConvertSidToStringSidW")
    try:
        return ctypes.wstring_at(out.value)  # type: ignore[arg-type]
    finally:
        k.kernel32.LocalFree(out)


def folder(sid: int) -> str:
    """%LOCALAPPDATA%\\Packages\\<profile>\\AC: low-integrity folder writable by the container."""
    out = ctypes.c_void_p()
    k.check_hr(k.userenv.GetAppContainerFolderPath(sid_string(sid), ctypes.byref(out)),
               "GetAppContainerFolderPath")
    try:
        return ctypes.wstring_at(out.value)  # type: ignore[arg-type]
    finally:
        k.ole32.CoTaskMemFree(out)


def _trustee(sid: int) -> k.TRUSTEE_W:
    return k.TRUSTEE_W(None, 0, k.TRUSTEE_IS_SID, k.TRUSTEE_IS_UNKNOWN, sid)


def _rights(dacl: int, sid: int) -> int:
    mask = w.DWORD()
    err = k.advapi32.GetEffectiveRightsFromAclW(dacl, ctypes.byref(_trustee(sid)), ctypes.byref(mask))
    return 0 if err else mask.value  # unknown = not granted; granting again is harmless


def _has_read(path: str, sid: int, all_packages: int) -> bool:
    dacl, sd = k.PACL(), ctypes.c_void_p()
    k.check_err(k.advapi32.GetNamedSecurityInfoW(path, k.SE_FILE_OBJECT, k.DACL_SECURITY_INFORMATION,
                                                 None, None, ctypes.byref(dacl), None, ctypes.byref(sd)),
                f"GetNamedSecurityInfoW {path}")
    try:
        if not dacl.value:  # NULL DACL = everyone has access
            return True
        return any(_rights(dacl.value, s) & READ_EXEC == READ_EXEC for s in (sid, all_packages))
    finally:
        k.kernel32.LocalFree(sd)


def _grant_read(path: str, sid: int) -> None:
    dacl, sd, new = k.PACL(), ctypes.c_void_p(), k.PACL()
    k.check_err(k.advapi32.GetNamedSecurityInfoW(path, k.SE_FILE_OBJECT, k.DACL_SECURITY_INFORMATION,
                                                 None, None, ctypes.byref(dacl), None, ctypes.byref(sd)),
                f"GetNamedSecurityInfoW {path}")
    try:
        ea = k.EXPLICIT_ACCESS_W(k.GENERIC_READ | k.GENERIC_EXECUTE, k.GRANT_ACCESS,
                                 k.SUB_CONTAINERS_AND_OBJECTS_INHERIT, _trustee(sid))
        k.check_err(k.advapi32.SetEntriesInAclW(1, ctypes.byref(ea), dacl, ctypes.byref(new)),
                    "SetEntriesInAclW")
        try:  # propagates the inheritable ACE to everything below path
            k.check_err(k.advapi32.SetNamedSecurityInfoW(path, k.SE_FILE_OBJECT, k.DACL_SECURITY_INFORMATION,
                                                         None, None, new, None),
                        f"SetNamedSecurityInfoW {path}")
        finally:
            k.kernel32.LocalFree(new)
    finally:
        k.kernel32.LocalFree(sd)


def runtime_dirs(paths: Iterable[str] | None = None) -> list[str]:
    """Directories the worker interpreter must read: base install + every sys.path directory."""
    cand = [sys.base_prefix, *(sys.path if paths is None else paths)]
    out: list[str] = []
    for p in cand:
        if p and os.path.isabs(p) and os.path.isdir(p):
            for rp in dict.fromkeys((os.path.abspath(p), os.path.realpath(p))):  # uv links 3.15 -> 3.15.3
                if not any(rp == o or rp.startswith(o.rstrip("\\") + "\\") for o in out):
                    out.append(rp)
    return out


def ensure_runtime_readable(sid: int, dirs: Iterable[str]) -> list[str]:
    """Grant the profile read/execute where neither it nor ALL APPLICATION PACKAGES has it.
    Changes ACLs of the examiner's Python install (never of evidence); returns the changed dirs."""
    allp = k.PSID()
    k.check(k.advapi32.ConvertStringSidToSidW(ALL_APP_PACKAGES, ctypes.byref(allp)), "ConvertStringSidToSidW")
    changed = []
    try:
        for d in dirs:
            if not _has_read(d, sid, int(allp.value or 0)):
                _grant_read(d, sid)
                changed.append(d)
    finally:
        k.kernel32.LocalFree(allp)
    return changed
