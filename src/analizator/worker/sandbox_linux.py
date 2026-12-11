"""Linux isolation for the parser worker (SPEC 4.5, T-012e2, T-012e5).

Two layers, both REQUIRED (no fallback, SPEC 4.6 p.4):
- Landlock: deny every filesystem access the running ABI can express, except reading the
  directories in `read_paths` (Python runtime, sys.path, system libraries) and writing inside a
  per-run `tmpdir`. TCP bind/connect is denied (ABI >= 4), abstract UNIX sockets and signals are
  scoped (ABI >= 6).
- seccomp-bpf deny-list: kills the process on socket/socketpair (any domain: IPC uses inherited
  pipes), process creation (clone, clone3, fork, vfork), execve/execveat, ptrace and friends,
  the module-loading and namespace escapes (init_module, finit_module, delete_module, unshare,
  setns, keyctl), io_uring_setup, and on x86_64 the x32 ABI (X32_SYSCALL_BIT) so nothing slips
  under the table. Audit note (TP-6): the list covers the escapes verified against
  include/uapi/asm-generic/unistd.h; converting it to an allow-list of what CPython itself
  needs (brk, mmap family, futex, clock_gettime, getrandom, rt_sig*, ...) is the hardening
  follow-up, because one missing number is SIGSYS on an untested kernel. Python must run
  single-threaded after this point (clone is denied).

Both are inherited by nothing (the worker cannot create processes) and cannot be lifted.
"""
from __future__ import annotations

import ctypes
import os
import struct
import sys
from collections.abc import Iterable

# --- Landlock ---------------------------------------------------------------------------------
SYS_LANDLOCK_CREATE_RULESET = 444  # same number on x86_64 and aarch64
SYS_LANDLOCK_ADD_RULE = 445
SYS_LANDLOCK_RESTRICT_SELF = 446
LANDLOCK_CREATE_RULESET_VERSION = 1
LANDLOCK_RULE_PATH_BENEATH = 1

FS_EXECUTE, FS_WRITE_FILE, FS_READ_FILE, FS_READ_DIR = 1 << 0, 1 << 1, 1 << 2, 1 << 3
FS_REMOVE_DIR, FS_REMOVE_FILE, FS_MAKE_CHAR, FS_MAKE_DIR = 1 << 4, 1 << 5, 1 << 6, 1 << 7
FS_MAKE_REG, FS_MAKE_SOCK, FS_MAKE_FIFO, FS_MAKE_BLOCK = 1 << 8, 1 << 9, 1 << 10, 1 << 11
FS_MAKE_SYM, FS_REFER, FS_TRUNCATE, FS_IOCTL_DEV = 1 << 12, 1 << 13, 1 << 14, 1 << 15
NET_BIND_TCP, NET_CONNECT_TCP = 1 << 0, 1 << 1
SCOPE_ABSTRACT_UNIX_SOCKET, SCOPE_SIGNAL = 1 << 0, 1 << 1

READ = FS_READ_FILE | FS_READ_DIR
WRITE_TMP = READ | FS_WRITE_FILE | FS_MAKE_REG | FS_MAKE_DIR | FS_REMOVE_FILE | FS_REMOVE_DIR
SYSTEM_READ_PATHS = ("/usr/lib", "/usr/lib64", "/lib", "/lib64", "/usr/share/zoneinfo")


class LandlockError(RuntimeError):
    """Landlock or seccomp is unavailable or could not be applied (hard error)."""


def handled_fs(abi: int) -> int:
    """Filesystem rights the kernel can restrict at this Landlock ABI."""
    if abi < 1:
        raise LandlockError(f"unsupported Landlock ABI {abi}")
    mask = (1 << 13) - 1  # ABI 1: bits 0..12
    if abi >= 2:
        mask |= FS_REFER
    if abi >= 3:
        mask |= FS_TRUNCATE
    if abi >= 5:
        mask |= FS_IOCTL_DEV
    return mask


def ruleset_attr(abi: int) -> bytes:
    """struct landlock_ruleset_attr sized for the ABI (fs; net from ABI 4; scoped from ABI 6)."""
    if abi >= 6:
        return struct.pack("=QQQ", handled_fs(abi), NET_BIND_TCP | NET_CONNECT_TCP,
                           SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL)
    if abi >= 4:
        return struct.pack("=QQ", handled_fs(abi), NET_BIND_TCP | NET_CONNECT_TCP)
    return struct.pack("=Q", handled_fs(abi))


def _libc() -> ctypes.CDLL:
    try:
        return ctypes.CDLL(None, use_errno=True)
    except OSError as exc:  # pragma: no cover - platform specific
        raise LandlockError(f"libc unavailable: {exc}") from exc


def _call(libc: ctypes.CDLL, name: str, number: int, *args: object) -> int:
    result = libc.syscall(ctypes.c_long(number), *args)
    if result < 0:
        raise LandlockError(f"{name} failed: errno={ctypes.get_errno()}")
    return int(result)


def landlock_abi() -> int:
    """Running Landlock ABI version; LandlockError when Landlock is absent or disabled."""
    libc = _libc()
    return _call(libc, "landlock_create_ruleset(version)", SYS_LANDLOCK_CREATE_RULESET,
                 None, ctypes.c_size_t(0), ctypes.c_uint32(LANDLOCK_CREATE_RULESET_VERSION))


def python_read_paths() -> tuple[str, ...]:
    """Directories the interpreter needs after restriction: prefixes and sys.path (no cwd)."""
    cwd = os.getcwd()
    cands = [sys.prefix, sys.base_prefix, sys.exec_prefix, *sys.path]
    out: list[str] = []
    for p in cands:
        if p and os.path.isabs(p) and os.path.isdir(p) and p != cwd and p not in out:
            out.append(p)
    return tuple(out)


def _add_rule(libc: ctypes.CDLL, ruleset_fd: int, path: str, access: int) -> None:
    fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
    try:
        rule = struct.pack("=QI", access, fd)  # struct landlock_path_beneath_attr is packed
        _call(libc, f"landlock_add_rule({path})", SYS_LANDLOCK_ADD_RULE,
              ctypes.c_int(ruleset_fd), ctypes.c_int(LANDLOCK_RULE_PATH_BENEATH), rule,
              ctypes.c_uint32(0))
    finally:
        os.close(fd)


def landlock_restrict(tmpdir: str, read_paths: Iterable[str]) -> int:
    """Restrict the calling thread (and its future children) for good. Returns the ABI used."""
    if not os.path.isdir(tmpdir):
        raise LandlockError(f"tmpdir does not exist: {tmpdir}")
    abi = landlock_abi()
    libc = _libc()
    attr = ruleset_attr(abi)
    ruleset_fd = _call(libc, "landlock_create_ruleset", SYS_LANDLOCK_CREATE_RULESET, attr,
                       ctypes.c_size_t(len(attr)), ctypes.c_uint32(0))
    try:
        for path in read_paths:
            if os.path.isdir(path):
                _add_rule(libc, ruleset_fd, path, READ & handled_fs(abi))
        _add_rule(libc, ruleset_fd, tmpdir, WRITE_TMP & handled_fs(abi))
        if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            raise LandlockError(f"prctl(NO_NEW_PRIVS) failed: errno={ctypes.get_errno()}")
        _call(libc, "landlock_restrict_self", SYS_LANDLOCK_RESTRICT_SELF,
              ctypes.c_int(ruleset_fd), ctypes.c_uint32(0))
    finally:
        os.close(ruleset_fd)
    return abi


# --- seccomp-bpf ------------------------------------------------------------------------------
PR_SET_NO_NEW_PRIVS = 38
PR_SET_SECCOMP = 22
SECCOMP_MODE_FILTER = 2
SECCOMP_RET_KILL_PROCESS = 0x80000000
SECCOMP_RET_ALLOW = 0x7FFF0000
BPF_LD_W_ABS = 0x20
BPF_JEQ_K = 0x15
BPF_JGE_K = 0x35
BPF_RET_K = 0x06
OFF_NR, OFF_ARCH = 0, 4
X32_SYSCALL_BIT = 0x40000000

ARCHES: dict[str, tuple[int, dict[str, int]]] = {
    "x86_64": (0xC000003E, {
        "socket": 41, "socketpair": 53, "clone": 56, "fork": 57, "vfork": 58, "execve": 59,
        "ptrace": 101, "mount": 165, "umount2": 166, "kexec_load": 246, "keyctl": 250,
        "unshare": 272, "process_vm_readv": 310, "process_vm_writev": 311, "execveat": 322,
        "bpf": 321, "userfaultfd": 323, "io_uring_setup": 425, "clone3": 435, "setns": 308,
        "perf_event_open": 298,
    }),
    "aarch64": (0xC00000B7, {
        "socket": 198, "socketpair": 199, "clone": 220, "execve": 221, "ptrace": 117,
        "mount": 40, "umount2": 39, "kexec_load": 104, "keyctl": 219, "unshare": 97,
        "process_vm_readv": 270, "process_vm_writev": 271, "execveat": 281, "bpf": 280,
        "userfaultfd": 282, "io_uring_setup": 425, "clone3": 435, "setns": 268,
        "perf_event_open": 241,
    }),
}


def seccomp_program(machine: str) -> bytes:
    """Deny-list BPF: wrong arch -> kill; x32 -> kill; listed syscall -> kill; else allow."""
    if machine not in ARCHES:
        raise LandlockError(f"seccomp filter unsupported on {machine}")
    arch, numbers = ARCHES[machine]
    body: list[tuple[int, int, int, int]] = [(BPF_LD_W_ABS, 0, 0, OFF_ARCH)]
    body.append((BPF_JEQ_K, 0, -1, arch))  # -1 = jump to KILL (resolved below)
    body.append((BPF_LD_W_ABS, 0, 0, OFF_NR))
    if machine == "x86_64":
        body.append((BPF_JGE_K, -1, 0, X32_SYSCALL_BIT))
    for nr in sorted(numbers.values()):
        body.append((BPF_JEQ_K, -1, 0, nr))
    body.append((BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW))
    kill = len(body)
    body.append((BPF_RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS))
    out = bytearray()
    for i, (code, jt, jf, k) in enumerate(body):
        jt = kill - i - 1 if jt == -1 else jt
        jf = kill - i - 1 if jf == -1 else jf
        out += struct.pack("=HBBI", code, jt, jf, k)
    return bytes(out)


class _SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]


def apply_seccomp(machine: str | None = None) -> None:
    """Install the deny-list for this CPU. Irreversible; raises LandlockError on failure."""
    prog = seccomp_program(machine or os.uname().machine)
    buf = ctypes.create_string_buffer(prog, len(prog))
    fprog = _SockFprog(len(prog) // 8, ctypes.cast(buf, ctypes.c_void_p))
    libc = _libc()
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise LandlockError(f"prctl(NO_NEW_PRIVS) failed: errno={ctypes.get_errno()}")
    if libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(fprog), 0, 0) != 0:
        raise LandlockError(f"prctl(SECCOMP) failed: errno={ctypes.get_errno()}")


def apply_sandbox(tmpdir: str, extra_read: Iterable[str] = ()) -> str:
    """Landlock (required) then seccomp (required). Returns a description for the audit log."""
    paths = (*SYSTEM_READ_PATHS, *python_read_paths(), *extra_read)
    abi = landlock_restrict(tmpdir, paths)
    apply_seccomp()
    return f"landlock-abi{abi}+seccomp"
