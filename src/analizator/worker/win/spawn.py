# FILE: src/analizator/worker/win/spawn.py
"""Start a worker inside the AppContainer and a Job Object (T-012e3b). Import only on win32.

Everything is applied at creation, before the first worker instruction runs:
- SECURITY_CAPABILITIES with zero capabilities (AppContainer, Low integrity, no network);
- JOB_LIST: the job (one active process, optional memory and CPU caps, UI restrictions, kill on close);
- CHILD_PROCESS_POLICY: CreateProcess fails inside the worker;
- MITIGATION_POLICY: see MITIGATIONS;
- HANDLE_LIST: only the three IPC pipe ends are inherited.
"""
import ctypes
import msvcrt
import os
import subprocess
from collections.abc import Mapping, Sequence
from ctypes import wintypes as w
from typing import BinaryIO

from analizator.worker.win import winapi as k

# PROCESS_CREATION_MITIGATION_POLICY_*_ALWAYS_ON (winbase.h), first DWORD64.
MITIGATIONS = (
    (0x1 << 12)    # heap: terminate on corruption
    | (0x1 << 16)  # bottom-up ASLR
    | (0x1 << 20)  # high-entropy ASLR
    | (0x1 << 24)  # strict handle checks
    # NOT win32k lockdown (1 << 28): kills whoami.exe and _ctypes (user32/ole32 init), Windows 11 2026-12-13
    | (0x1 << 32)  # extension points (AppInit DLLs, IMEs, hooks) disabled
    | (0x1 << 36)  # dynamic code prohibited: no new executable memory (no JIT, no shellcode pages)
    | (0x1 << 48)  # non-system fonts disabled
    | (0x1 << 52)  # no images from remote (UNC) locations
    | (0x1 << 56)  # no images with a Low mandatory label
)
_ATTRS = 5
_100NS = 10_000_000


class SandboxedProcess:
    """The parts of subprocess.Popen that the supervisor uses; kill() ends the whole job."""

    def __init__(self, pi: k.PROCESS_INFORMATION, job: int, stdin: BinaryIO, stdout: BinaryIO,
                 stderr: BinaryIO) -> None:
        self._h, self._job = pi.hProcess, job
        self.pid = int(pi.dwProcessId)
        self.stdin, self.stdout, self.stderr = stdin, stdout, stderr
        self.returncode: int | None = None

    def poll(self) -> int | None:
        if self.returncode is None and self._h:
            code = w.DWORD()
            k.check(k.kernel32.GetExitCodeProcess(self._h, ctypes.byref(code)), "GetExitCodeProcess")
            if code.value != k.STILL_ACTIVE or k.kernel32.WaitForSingleObject(self._h, 0) == k.WAIT_OBJECT_0:
                self.returncode = int(code.value)
        return self.returncode

    def wait(self, timeout: float | None = None) -> int:
        ms = k.INFINITE if timeout is None else max(0, int(timeout * 1000))
        if self.poll() is None and k.kernel32.WaitForSingleObject(self._h, ms) != k.WAIT_OBJECT_0:
            raise subprocess.TimeoutExpired("worker", timeout or 0)
        rc = self.poll()
        assert rc is not None
        return rc

    def kill(self) -> None:
        if self._job:
            k.kernel32.TerminateJobObject(self._job, 1)

    def close(self) -> None:
        """Release the handles; closing the job kills anything still in it (KILL_ON_JOB_CLOSE)."""
        for h in (self._h, self._job):
            if h:
                k.kernel32.CloseHandle(h)
        self._h = self._job = 0


def make_job(memory_bytes: int | None, cpu_seconds: int | None, ui_limits: int = k.JOB_OBJECT_UILIMIT_ALL) -> int:
    job = k.kernel32.CreateJobObjectW(None, None)
    k.check(job, "CreateJobObjectW")
    info = k.JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    b = info.BasicLimitInformation
    b.LimitFlags = (k.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | k.JOB_OBJECT_LIMIT_ACTIVE_PROCESS
                    | k.JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION)
    b.ActiveProcessLimit = 1
    if cpu_seconds is not None:
        b.LimitFlags |= k.JOB_OBJECT_LIMIT_PROCESS_TIME
        b.PerProcessUserTimeLimit = cpu_seconds * _100NS
    if memory_bytes is not None:
        b.LimitFlags |= k.JOB_OBJECT_LIMIT_PROCESS_MEMORY | k.JOB_OBJECT_LIMIT_JOB_MEMORY
        info.ProcessMemoryLimit = info.JobMemoryLimit = memory_bytes
    try:
        k.check(k.kernel32.SetInformationJobObject(job, k.JobObjectExtendedLimitInformation,
                                                   ctypes.byref(info), ctypes.sizeof(info)), "job limits")
        ui = w.DWORD(ui_limits)
        k.check(k.kernel32.SetInformationJobObject(job, k.JobObjectBasicUIRestrictions,
                                                   ctypes.byref(ui), ctypes.sizeof(ui)), "job UI limits")
    except OSError:
        k.kernel32.CloseHandle(job)
        raise
    return int(job)


def env_block(env: Mapping[str, str]) -> ctypes.Array[ctypes.c_wchar]:
    """CREATE_UNICODE_ENVIRONMENT block, sorted case-insensitively as Windows expects."""
    for name, value in env.items():
        if not name or "=" in name or "\0" in name or "\0" in value:
            raise ValueError(f"invalid environment variable {name!r}")
    items = sorted(env.items(), key=lambda kv: kv[0].upper())
    return ctypes.create_unicode_buffer("".join(f"{n}={v}\0" for n, v in items) + "\0")


class _AttrList:
    """PROC_THREAD_ATTRIBUTE_LIST; keeps every value alive until the process exists."""

    def __init__(self) -> None:
        size = k.SIZE_T(0)
        k.kernel32.InitializeProcThreadAttributeList(None, _ATTRS, 0, ctypes.byref(size))
        self.buf = ctypes.create_string_buffer(size.value)
        k.check(k.kernel32.InitializeProcThreadAttributeList(self.buf, _ATTRS, 0, ctypes.byref(size)),
                "InitializeProcThreadAttributeList")
        self._keep: list[object] = []

    def add(self, attr: int, value: ctypes._CData) -> None:  # type: ignore[name-defined]
        self._keep.append(value)
        k.check(k.kernel32.UpdateProcThreadAttribute(self.buf, 0, attr, ctypes.byref(value),
                                                     ctypes.sizeof(value), None, None), f"attribute {attr:#x}")

    def close(self) -> None:
        k.kernel32.DeleteProcThreadAttributeList(self.buf)


def _pipes() -> tuple[list[int], list[int], list[int]]:
    """(child fds, child handles, parent fds) for stdin, stdout, stderr; child ends inheritable."""
    pairs = [os.pipe() for _ in range(3)]
    child = [pairs[0][0], pairs[1][1], pairs[2][1]]
    parent = [pairs[0][1], pairs[1][0], pairs[2][0]]
    handles = [msvcrt.get_osfhandle(fd) for fd in child]
    for h in handles:
        os.set_handle_inheritable(h, True)
    return child, handles, parent


def spawn(argv: Sequence[str], env: Mapping[str, str], cwd: str, sid: int, memory_bytes: int | None,
          cpu_seconds: int | None, *, mitigations: int = MITIGATIONS, ui_limits: int = k.JOB_OBJECT_UILIMIT_ALL,
          no_window: bool = False, detached: bool = False) -> SandboxedProcess:
    """Keyword options exist for scripts/win_spawn_diag.py; production uses the defaults.
    CREATE_NO_WINDOW makes an AppContainer child fail with 0xC0000142 (Windows 11, 2026-12-13)."""
    job = make_job(memory_bytes, cpu_seconds, ui_limits)
    child, handles, parent = _pipes()
    attrs = _AttrList()
    try:
        attrs.add(k.PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, k.SECURITY_CAPABILITIES(sid, None, 0, 0))
        attrs.add(k.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, (w.HANDLE * 3)(*handles))
        attrs.add(k.PROC_THREAD_ATTRIBUTE_JOB_LIST, (w.HANDLE * 1)(job))
        attrs.add(k.PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, w.DWORD(k.PROCESS_CREATION_CHILD_PROCESS_RESTRICTED))
        attrs.add(k.PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, ctypes.c_uint64(mitigations))
        si = k.STARTUPINFOEXW()
        si.StartupInfo.cb = ctypes.sizeof(si)
        si.StartupInfo.dwFlags = k.STARTF_USESTDHANDLES
        si.StartupInfo.hStdInput, si.StartupInfo.hStdOutput, si.StartupInfo.hStdError = handles
        si.lpAttributeList = ctypes.cast(attrs.buf, ctypes.c_void_p)
        pi = k.PROCESS_INFORMATION()
        cmd = ctypes.create_unicode_buffer(subprocess.list2cmdline(list(argv)))
        envb = env_block(env)
        flags = (k.CREATE_SUSPENDED | k.CREATE_UNICODE_ENVIRONMENT | k.EXTENDED_STARTUPINFO_PRESENT
                 | (k.CREATE_NO_WINDOW if no_window else 0) | (k.DETACHED_PROCESS if detached else 0))
        k.check(k.kernel32.CreateProcessW(argv[0], cmd, None, None, True, flags, ctypes.cast(envb, ctypes.c_void_p),
                                          cwd, ctypes.byref(si), ctypes.byref(pi)), "CreateProcessW")
    except BaseException:
        for fd in child + parent:
            os.close(fd)
        k.kernel32.CloseHandle(job)
        raise
    finally:
        attrs.close()
    for fd in child:
        os.close(fd)
    k.kernel32.ResumeThread(pi.hThread)
    k.kernel32.CloseHandle(pi.hThread)
    return SandboxedProcess(pi, job, os.fdopen(parent[0], "wb"), os.fdopen(parent[1], "rb"),
                            os.fdopen(parent[2], "rb"))
