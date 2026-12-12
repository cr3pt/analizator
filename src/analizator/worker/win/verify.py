# FILE: src/analizator/worker/win/verify.py
"""Worker-side check on Windows (T-012e3b): the sandbox is applied by the parent at creation,
so the worker only VERIFIES it before importing any parser. Import only on win32."""
import ctypes
from ctypes import wintypes as w

from analizator.worker.win import winapi as k


class WindowsSandboxError(RuntimeError):
    pass


def _token_dword(token: int, cls: int) -> int:
    """First DWORD of a token information class (TokenCapabilities: TOKEN_GROUPS.GroupCount)."""
    buf, n = (w.DWORD * 16)(), w.DWORD()  # room for TOKEN_GROUPS with one entry
    k.check(k.advapi32.GetTokenInformation(token, cls, buf, ctypes.sizeof(buf), ctypes.byref(n)),
            "GetTokenInformation")
    return int(buf[0])


def check_sandboxed() -> None:
    """AppContainer token with zero capabilities, inside a job; raises otherwise."""
    proc = k.kernel32.GetCurrentProcess()
    token = w.HANDLE()
    k.check(k.advapi32.OpenProcessToken(proc, k.TOKEN_QUERY, ctypes.byref(token)), "OpenProcessToken")
    try:
        if not _token_dword(token, k.TokenIsAppContainer):
            raise WindowsSandboxError("worker is not running in an AppContainer")
        if _token_dword(token, k.TokenCapabilities):  # a buffer too small (many) raises too
            raise WindowsSandboxError("worker AppContainer token has capabilities")
    finally:
        k.kernel32.CloseHandle(token)
    in_job = w.BOOL()
    k.check(k.kernel32.IsProcessInJob(proc, None, ctypes.byref(in_job)), "IsProcessInJob")
    if not in_job.value:
        raise WindowsSandboxError("worker is not in a job object")
