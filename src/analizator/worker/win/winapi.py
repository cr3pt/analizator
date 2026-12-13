# FILE: src/analizator/worker/win/winapi.py
"""ctypes prototypes for the Windows worker sandbox (T-012e3). Import only on win32.

Every function gets argtypes/restype: without them ctypes truncates 64-bit handles and pointers.
"""
import ctypes
from ctypes import wintypes as w

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
userenv = ctypes.WinDLL("userenv", use_last_error=True)
ole32 = ctypes.WinDLL("ole32", use_last_error=True)

PSID = ctypes.c_void_p
PACL = ctypes.c_void_p
SIZE_T = ctypes.c_size_t
HRESULT = ctypes.c_long

CREATE_SUSPENDED = 0x00000004
CREATE_UNICODE_ENVIRONMENT = 0x00000400
EXTENDED_STARTUPINFO_PRESENT = 0x00080000
CREATE_NO_WINDOW = 0x08000000
DETACHED_PROCESS = 0x00000008
STARTF_USESTDHANDLES = 0x00000100
INFINITE = 0xFFFFFFFF
WAIT_OBJECT_0 = 0
STILL_ACTIVE = 259

PROC_THREAD_ATTRIBUTE_HANDLE_LIST = 0x00020002
PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY = 0x00020007
PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = 0x00020009
PROC_THREAD_ATTRIBUTE_JOB_LIST = 0x0002000D
PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY = 0x0002000E
PROCESS_CREATION_CHILD_PROCESS_RESTRICTED = 0x01

JobObjectBasicUIRestrictions = 4
JobObjectExtendedLimitInformation = 9
JOB_OBJECT_LIMIT_PROCESS_TIME = 0x00000002
JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200
JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION = 0x00000400
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
JOB_OBJECT_UILIMIT_ALL = 0x000000FF

TokenIsAppContainer = 29
TokenCapabilities = 30
TOKEN_QUERY = 0x0008

SE_FILE_OBJECT = 1
DACL_SECURITY_INFORMATION = 0x00000004
GRANT_ACCESS = 1
SUB_CONTAINERS_AND_OBJECTS_INHERIT = 0x3
TRUSTEE_IS_SID = 0
TRUSTEE_IS_UNKNOWN = 0
GENERIC_READ = 0x80000000
GENERIC_EXECUTE = 0x20000000
FILE_GENERIC_READ = 0x00120089
FILE_GENERIC_EXECUTE = 0x001200A0
HRESULT_ALREADY_EXISTS = -2147024713  # HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS) = 0x800700B7


class STARTUPINFOW(ctypes.Structure):
    _fields_ = [("cb", w.DWORD), ("lpReserved", w.LPWSTR), ("lpDesktop", w.LPWSTR),
                ("lpTitle", w.LPWSTR), ("dwX", w.DWORD), ("dwY", w.DWORD), ("dwXSize", w.DWORD),
                ("dwYSize", w.DWORD), ("dwXCountChars", w.DWORD), ("dwYCountChars", w.DWORD),
                ("dwFillAttribute", w.DWORD), ("dwFlags", w.DWORD), ("wShowWindow", w.WORD),
                ("cbReserved2", w.WORD), ("lpReserved2", ctypes.c_void_p), ("hStdInput", w.HANDLE),
                ("hStdOutput", w.HANDLE), ("hStdError", w.HANDLE)]


class STARTUPINFOEXW(ctypes.Structure):
    _fields_ = [("StartupInfo", STARTUPINFOW), ("lpAttributeList", ctypes.c_void_p)]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [("hProcess", w.HANDLE), ("hThread", w.HANDLE), ("dwProcessId", w.DWORD),
                ("dwThreadId", w.DWORD)]


class SECURITY_CAPABILITIES(ctypes.Structure):
    _fields_ = [("AppContainerSid", PSID), ("Capabilities", ctypes.c_void_p),
                ("CapabilityCount", w.DWORD), ("Reserved", w.DWORD)]


class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", w.DWORD), ("MinimumWorkingSetSize", SIZE_T),
                ("MaximumWorkingSetSize", SIZE_T), ("ActiveProcessLimit", w.DWORD),
                ("Affinity", ctypes.c_size_t), ("PriorityClass", w.DWORD), ("SchedulingClass", w.DWORD)]


class IO_COUNTERS(ctypes.Structure):
    _fields_ = [(n, ctypes.c_uint64) for n in (
        "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
        "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION), ("IoInfo", IO_COUNTERS),
                ("ProcessMemoryLimit", SIZE_T), ("JobMemoryLimit", SIZE_T),
                ("PeakProcessMemoryUsed", SIZE_T), ("PeakJobMemoryUsed", SIZE_T)]


class TRUSTEE_W(ctypes.Structure):
    _fields_ = [("pMultipleTrustee", ctypes.c_void_p), ("MultipleTrusteeOperation", ctypes.c_int),
                ("TrusteeForm", ctypes.c_int), ("TrusteeType", ctypes.c_int), ("ptstrName", ctypes.c_void_p)]


class EXPLICIT_ACCESS_W(ctypes.Structure):
    _fields_ = [("grfAccessPermissions", w.DWORD), ("grfAccessMode", ctypes.c_int),
                ("grfInheritance", w.DWORD), ("Trustee", TRUSTEE_W)]


def _proto(fn: object, restype: object, *argtypes: object) -> None:
    fn.restype = restype  # type: ignore[attr-defined]
    fn.argtypes = argtypes  # type: ignore[attr-defined]


_P = ctypes.POINTER
_proto(kernel32.CloseHandle, w.BOOL, w.HANDLE)
_proto(kernel32.InitializeProcThreadAttributeList, w.BOOL, ctypes.c_void_p, w.DWORD, w.DWORD, _P(SIZE_T))
_proto(kernel32.UpdateProcThreadAttribute, w.BOOL, ctypes.c_void_p, w.DWORD, SIZE_T, ctypes.c_void_p,
       SIZE_T, ctypes.c_void_p, ctypes.c_void_p)
_proto(kernel32.DeleteProcThreadAttributeList, None, ctypes.c_void_p)
_proto(kernel32.CreateProcessW, w.BOOL, w.LPCWSTR, w.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, w.BOOL,
       w.DWORD, ctypes.c_void_p, w.LPCWSTR, _P(STARTUPINFOEXW), _P(PROCESS_INFORMATION))
_proto(kernel32.ResumeThread, w.DWORD, w.HANDLE)
_proto(kernel32.CreateJobObjectW, w.HANDLE, ctypes.c_void_p, w.LPCWSTR)
_proto(kernel32.SetInformationJobObject, w.BOOL, w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD)
_proto(kernel32.TerminateJobObject, w.BOOL, w.HANDLE, w.UINT)
_proto(kernel32.TerminateProcess, w.BOOL, w.HANDLE, w.UINT)
_proto(kernel32.IsProcessInJob, w.BOOL, w.HANDLE, w.HANDLE, _P(w.BOOL))
_proto(kernel32.GetCurrentProcess, w.HANDLE)
_proto(kernel32.WaitForSingleObject, w.DWORD, w.HANDLE, w.DWORD)
_proto(kernel32.GetExitCodeProcess, w.BOOL, w.HANDLE, _P(w.DWORD))
_proto(kernel32.LocalFree, ctypes.c_void_p, ctypes.c_void_p)
_proto(advapi32.OpenProcessToken, w.BOOL, w.HANDLE, w.DWORD, _P(w.HANDLE))
_proto(advapi32.GetTokenInformation, w.BOOL, w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD, _P(w.DWORD))
_proto(advapi32.FreeSid, ctypes.c_void_p, PSID)
_proto(advapi32.ConvertSidToStringSidW, w.BOOL, PSID, _P(ctypes.c_void_p))
_proto(advapi32.ConvertStringSidToSidW, w.BOOL, w.LPCWSTR, _P(PSID))
_proto(advapi32.GetNamedSecurityInfoW, w.DWORD, w.LPCWSTR, ctypes.c_int, w.DWORD, ctypes.c_void_p,
       ctypes.c_void_p, _P(PACL), ctypes.c_void_p, _P(ctypes.c_void_p))
_proto(advapi32.SetNamedSecurityInfoW, w.DWORD, w.LPWSTR, ctypes.c_int, w.DWORD, PSID, PSID, PACL, PACL)
_proto(advapi32.SetEntriesInAclW, w.DWORD, w.ULONG, _P(EXPLICIT_ACCESS_W), PACL, _P(PACL))
_proto(advapi32.GetEffectiveRightsFromAclW, w.DWORD, PACL, _P(TRUSTEE_W), _P(w.DWORD))
_proto(userenv.CreateAppContainerProfile, HRESULT, w.LPCWSTR, w.LPCWSTR, w.LPCWSTR, ctypes.c_void_p,
       w.DWORD, _P(PSID))
_proto(userenv.DeriveAppContainerSidFromAppContainerName, HRESULT, w.LPCWSTR, _P(PSID))
_proto(userenv.GetAppContainerFolderPath, HRESULT, w.LPCWSTR, _P(ctypes.c_void_p))
_proto(ole32.CoTaskMemFree, None, ctypes.c_void_p)


def check(ok: object, what: str) -> None:
    """Raise OSError with GetLastError for a failed BOOL call."""
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error(), what)  # type: ignore[attr-defined]


def check_hr(hr: int, what: str) -> None:
    if hr < 0:
        raise OSError(f"{what} failed: HRESULT 0x{hr & 0xFFFFFFFF:08x}")


def check_err(err: int, what: str) -> None:
    if err:
        raise ctypes.WinError(err, what)  # type: ignore[attr-defined]
