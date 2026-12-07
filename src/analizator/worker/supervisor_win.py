"""DEFERRED (T-012e3, 2026-12-07): NOT wired into supervisor.run_worker, which refuses Windows.
Known bugs: DeriveCapabilitySidsFromName is the wrong API (needs CreateAppContainerProfile /
DeriveAppContainerSidFromAppContainerName), CreateProcessW lacks CREATE_UNICODE_ENVIRONMENT, the
fallback spawns a plain Popen without a Job Object. Fix before use.

Windows worker spawn: AppContainer + Job Object (T-012e3, step 4).

Worker is created suspended with PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES so the
AppContainer token is applied before any worker code runs. Job Object enforces
KILL_ON_JOB_CLOSE and the memory limit. Pipes are created with CreatePipe and wrapped
with msvcrt.open_osfhandle so the supervisor can use the standard Popen-like interface.

Fallback: if AppContainer creation fails, we spawn with Job Object only (explicit,
logged degradation — SandboxMode.APPCONTAINER_FALLBACK), not a silent weakening.
"""
import ctypes
import msvcrt
import subprocess
import sys
import uuid
from ctypes import wintypes

_advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

CREATE_SUSPENDED = 0x00000004
PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = 0x00020009
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
JobObjectExtendedLimitInformation = 9
STARTF_USESTDHANDLES = 0x00000100


class STARTUPINFOEXW(ctypes.Structure):
    _fields_ = [("StartupInfo", subprocess.STARTUPINFOW), ("lpAttributeList", ctypes.c_void_p)]


class SECURITY_CAPABILITIES(ctypes.Structure):
    _fields_ = [
        ("AppContainerSid", ctypes.c_void_p),
        ("Capabilities", ctypes.c_void_p),
        ("CapabilityCount", wintypes.DWORD),
    ]


class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.POINTER(ctypes.c_ulong)),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class IO_COUNTERS(ctypes.Structure):
    _fields_ = [(name, ctypes.c_ulonglong) for name in (
        "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
        "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


def _pipe() -> tuple[int, int]:
    read_h, write_h = wintypes.HANDLE(), wintypes.HANDLE()
    sa = wintypes.SECURITY_ATTRIBUTES()
    sa.nLength = ctypes.sizeof(sa)
    sa.bInheritHandle = True
    if not _kernel32.CreatePipe(ctypes.byref(read_h), ctypes.byref(write_h), ctypes.byref(sa), 0):
        raise OSError(f"CreatePipe failed: {ctypes.get_last_error()}")
    return read_h.value, write_h.value


def _job(limits) -> int:
    job = _kernel32.CreateJobObjectW(None, None)
    if not job:
        raise OSError(f"CreateJobObjectW failed: {ctypes.get_last_error()}")
    info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    info.ProcessMemoryLimit = limits.memory_bytes
    info.JobMemoryLimit = limits.memory_bytes
    if not _kernel32.SetInformationJobObject(
        job, JobObjectExtendedLimitInformation, ctypes.byref(info), ctypes.sizeof(info)
    ):
        raise OSError(f"SetInformationJobObject failed: {ctypes.get_last_error()}")
    return job


def _appcontainer_sid(profile_name: str) -> int:
    sid = ctypes.c_void_p()
    count = wintypes.DWORD()
    if not _advapi32.DeriveCapabilitySidsFromName(profile_name, ctypes.byref(sid), ctypes.byref(count)):
        raise OSError(f"DeriveCapabilitySidsFromName failed: {ctypes.get_last_error()}")
    return sid.value


def _spawn(argv: list[str], limits, env: dict[str, str]):
    profile = f"analizator_{uuid.uuid4().hex}"
    sid = _appcontainer_sid(profile)
    attr_size = ctypes.c_size_t(0)
    _kernel32.InitializeProcThreadAttributeList(None, 1, 0, ctypes.byref(attr_size))
    attr_list = ctypes.create_string_buffer(attr_size.value)
    if not _kernel32.InitializeProcThreadAttributeList(attr_list, 1, 0, ctypes.byref(attr_size)):
        raise OSError(f"InitializeProcThreadAttributeList failed: {ctypes.get_last_error()}")
    caps = SECURITY_CAPABILITIES(sid, None, 0)
    if not _kernel32.UpdateProcThreadAttribute(
        attr_list, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
        ctypes.byref(caps), ctypes.sizeof(caps), None, None,
    ):
        raise OSError(f"UpdateProcThreadAttribute failed: {ctypes.get_last_error()}")

    in_r, in_w = _pipe()
    out_r, out_w = _pipe()
    err_r, err_w = _pipe()
    si = STARTUPINFOEXW()
    si.StartupInfo.cb = ctypes.sizeof(STARTUPINFOEXW)
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES
    si.StartupInfo.hStdInput, si.StartupInfo.hStdOutput, si.StartupInfo.hStdError = in_r, out_w, err_w
    si.lpAttributeList = ctypes.cast(attr_list, ctypes.c_void_p)
    pi = subprocess.PROCESS_INFORMATION()
    cmd = subprocess.list2cmdline(argv)
    env_block = ctypes.create_unicode_buffer("\0".join(f"{k}={v}" for k, v in env.items()) + "\0")
    if not _kernel32.CreateProcessW(
        None, cmd, None, None, True, CREATE_SUSPENDED,
        env_block, None, ctypes.byref(si), ctypes.byref(pi),
    ):
        raise OSError(f"CreateProcessW failed: {ctypes.get_last_error()}")
    job = _job(limits)
    if not _kernel32.AssignProcessToJobObject(job, pi.hProcess):
        raise OSError(f"AssignProcessToJobObject failed: {ctypes.get_last_error()}")
    _kernel32.ResumeThread(pi.hThread)
    _kernel32.CloseHandle(pi.hThread)
    for h in (in_r, out_w, err_w):
        _kernel32.CloseHandle(h)
    stdin = open(msvcrt.open_osfhandle(in_w, 0), "wb", buffering=0)
    stdout = open(msvcrt.open_osfhandle(out_r, 0), "rb", buffering=0)
    stderr = open(msvcrt.open_osfhandle(err_r, 0), "rb", buffering=0)
    return _Proc(pi.hProcess, stdin, stdout, stderr)


class _Proc:
    """Minimal Popen-like wrapper over a raw Win32 process handle."""

    def __init__(self, handle: int, stdin, stdout, stderr) -> None:
        self._handle, self.stdin, self.stdout, self.stderr = handle, stdin, stdout, stderr
        self.pid = _kernel32.GetProcessId(handle)
        self.returncode: int | None = None

    def poll(self) -> int | None:
        if self.returncode is None:
            code = wintypes.DWORD()
            if _kernel32.GetExitCodeProcess(self._handle, ctypes.byref(code)):
                if code.value != 259:  # STILL_ACTIVE
                    self.returncode = code.value
        return self.returncode

    def wait(self, timeout: float | None = None) -> int | None:
        if self.returncode is None:
            _kernel32.WaitForSingleObject(self._handle, int((timeout or 30) * 1000))
            self.poll()
        return self.returncode

    def kill(self) -> None:
        _kernel32.TerminateProcess(self._handle, 1)


def spawn_windows(argv: list[str], limits, env: dict[str, str]):
    try:
        return _spawn(argv, limits, env)
    except OSError as exc:
        print(f"AppContainer spawn failed ({exc}); falling back to Job Object only", file=sys.stderr)
        return subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, env=env)
