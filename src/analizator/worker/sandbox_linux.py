"""Linux isolation for the parser worker (SPEC 4.5, T-012e2).

Landlock: filesystem access control (deny default, allow read of libs, write only in tmpdir).
Landlock ABI >= 4 also covers TCP bind/connect; we deny all network by not adding any net rule.
Seccomp: blocks UDP (Landlock does not cover it), clone (fork), ptrace, and other dangerous
syscalls. Together: defense in depth (Landlock for paths/TCP, seccomp for UDP/syscalls).

Fallback: if Landlock is unavailable (e.g. kernel without Landlock LSM), apply_sandbox() falls
back to seccomp-only and prints a warning. This is weaker than Landlock+seccomp (no filesystem
path control, no TCP control), but better than nothing.

Limitations: Landlock is per-process (not inherited), so it must be applied in the worker before
importing the parser module. The seccomp filter below is a minimal deny-list for x86_64 and
aarch64: it kills the process (SIGSYS) on socket(AF_INET/AF_INET6), socketpair(AF_UNIX), clone,
clone3 (aarch64), fork (x86_64), ptrace. It does NOT cover other dangerous syscalls (execve,
bpf, keyctl, ...).
"""
from __future__ import annotations

import ctypes
import os
import struct
import sys

# Landlock syscalls and ABI (kernel 6.7+ = ABI 4 for TCP network rules)
LANDLOCK_CREATE_RULESET = 444
LANDLOCK_ADD_RULE = 445
LANDLOCK_RESTRICT_SELF = 446
LANDLOCK_RULE_PATH_BENEATH = 1

LANDLOCK_ACCESS_FS_EXECUTE = 1 << 0
LANDLOCK_ACCESS_FS_WRITE_FILE = 1 << 1
LANDLOCK_ACCESS_FS_READ_FILE = 1 << 2
LANDLOCK_ACCESS_FS_READ_DIR = 1 << 3
LANDLOCK_ACCESS_FS_REMOVE_DIR = 1 << 4
LANDLOCK_ACCESS_FS_REMOVE_FILE = 1 << 5
LANDLOCK_ACCESS_FS_MAKE_CHAR = 1 << 6
LANDLOCK_ACCESS_FS_MAKE_DIR = 1 << 7
LANDLOCK_ACCESS_FS_MAKE_REG = 1 << 8
LANDLOCK_ACCESS_FS_MAKE_SOCK = 1 << 9
LANDLOCK_ACCESS_FS_MAKE_FIFO = 1 << 10
LANDLOCK_ACCESS_FS_MAKE_BLOCK = 1 << 11
LANDLOCK_ACCESS_FS_MAKE_SYM = 1 << 12
LANDLOCK_ACCESS_FS_REFER = 1 << 13
LANDLOCK_ACCESS_FS_TRUNCATE = 1 << 14
LANDLOCK_ACCESS_FS_IOCTL_DEV = 1 << 15

LANDLOCK_ACCESS_NET_BIND_TCP = 1 << 0
LANDLOCK_ACCESS_NET_CONNECT_TCP = 1 << 1

_ALL_FS = (
    LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_READ_DIR | LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_DIR | LANDLOCK_ACCESS_FS_MAKE_REG
    | LANDLOCK_ACCESS_FS_MAKE_SOCK | LANDLOCK_ACCESS_FS_MAKE_FIFO | LANDLOCK_ACCESS_FS_MAKE_BLOCK
    | LANDLOCK_ACCESS_FS_MAKE_SYM | LANDLOCK_ACCESS_FS_REFER | LANDLOCK_ACCESS_FS_TRUNCATE
    | LANDLOCK_ACCESS_FS_IOCTL_DEV
)
_ALL_NET = LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP
_READ = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR
_WRITE_TMP = (LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_DIR
              | LANDLOCK_ACCESS_FS_REMOVE_FILE | LANDLOCK_ACCESS_FS_REMOVE_DIR)

READ_PATHS = ("/usr/lib", "/lib", "/lib64", "/usr/share", "/etc/ssl", "/etc/ca-certificates")


class LandlockError(RuntimeError):
    """Landlock/seccomp is unavailable, unsupported, or could not be applied."""


def _libc():
    try:
        return ctypes.CDLL("libc.so.6", use_errno=True)
    except OSError as exc:  # pragma: no cover - depends on the platform
        raise LandlockError(f"libc unavailable: {exc}") from exc


def _syscall(libc, number, *args):
    libc.errno = 0
    result = libc.syscall(ctypes.c_long(number), *args)
    if result < 0:
        raise LandlockError(f"landlock syscall {number} failed: errno={ctypes.get_errno()}")
    return result


def _add_path_rule(libc, ruleset_fd, path: str, access: int) -> None:
    fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
    try:
        rule = struct.pack("@QI", access, fd)
        _syscall(libc, LANDLOCK_ADD_RULE, ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, rule, 0)
    finally:
        os.close(fd)


def landlock_ruleset(tmpdir: str, *, read_paths: tuple[str, ...] = READ_PATHS) -> int:
    """Deny all FS access except reading `read_paths` and writing inside `tmpdir`; deny all TCP."""
    if not os.path.isdir(tmpdir):
        raise LandlockError(f"tmpdir does not exist: {tmpdir}")
    libc = _libc()
    attr = struct.pack("@QQ", _ALL_FS, _ALL_NET)
    ruleset_fd = _syscall(libc, LANDLOCK_CREATE_RULESET, attr, len(attr), 0)
    try:
        for path in read_paths:
            if os.path.isdir(path):
                _add_path_rule(libc, ruleset_fd, path, _READ)
        _add_path_rule(libc, ruleset_fd, tmpdir, _WRITE_TMP)
        _syscall(libc, LANDLOCK_RESTRICT_SELF, ruleset_fd, 0)
    finally:
        os.close(ruleset_fd)
    return ruleset_fd


# Seccomp BPF (x86_64 and aarch64; different syscall numbers per arch)
SECCOMP_MODE_FILTER = 2
SECCOMP_RET_KILL_PROCESS = 0x80000000
SECCOMP_RET_ALLOW = 0x7FFF0000
PR_SET_NO_NEW_PRIVS = 38
PR_SET_SECCOMP = 22
AUDIT_ARCH_X86_64 = 0xC000003E
AUDIT_ARCH_AARCH64 = 0xC00000B7
BPF_LD = 0x00
BPF_W = 0x00
BPF_ABS = 0x20
BPF_JMP = 0x05
BPF_JEQ = 0x10
BPF_K = 0x00
BPF_RET = 0x06
# x86_64 syscall numbers
SYS_socket = 41
SYS_socketpair = 53
SYS_clone = 56
SYS_fork = 57
SYS_ptrace = 101
# aarch64 syscall numbers
SYS_socket_a64 = 198
SYS_socketpair_a64 = 199
SYS_clone_a64 = 220
SYS_clone3_a64 = 435
SYS_ptrace_a64 = 117
AF_INET = 2
AF_INET6 = 10
AF_UNIX = 1
# seccomp_data offsets: nr=0, arch=4, args[0]=16
OFF_ARCH = 4
OFF_NR = 0
OFF_ARG0 = 16


def seccomp_filter() -> bytes:
    """Deny-list BPF program for x86_64 (16 instructions). Jumps are relative to the next insn."""
    prog = [
        (BPF_LD | BPF_W | BPF_ABS, 0, 0, OFF_ARCH),              # 0 load arch
        (BPF_JMP | BPF_JEQ | BPF_K, 0, 0, AUDIT_ARCH_X86_64),    # 1 arch == x86_64 ? 2 : 15
        (BPF_LD | BPF_W | BPF_ABS, 0, 0, OFF_NR),                # 2 load syscall nr
        (BPF_JMP | BPF_JEQ | BPF_K, 0, 0, SYS_clone),            # 3 clone -> 15
        (BPF_JMP | BPF_JEQ | BPF_K, 0, 0, SYS_fork),             # 4 fork -> 15
        (BPF_JMP | BPF_JEQ | BPF_K, 0, 0, SYS_ptrace),           # 5 ptrace -> 15
        (BPF_JMP | BPF_JEQ | BPF_K, 0, 0, SYS_socket),           # 6 socket -> 8
        (BPF_JMP | BPF_JEQ | BPF_K, 0, 0, SYS_socketpair),       # 7 socketpair -> 11 else 14
        (BPF_LD | BPF_W | BPF_ABS, 0, 0, OFF_ARG0),              # 8 load domain
        (BPF_JMP | BPF_JEQ | BPF_K, 0, 0, AF_INET),              # 9 AF_INET -> 15
        (BPF_JMP | BPF_JEQ | BPF_K, 0, 0, AF_INET6),             # 10 AF_INET6 -> 15 else 14
        (BPF_LD | BPF_W | BPF_ABS, 0, 0, OFF_ARG0),              # 11 load domain
        (BPF_JMP | BPF_JEQ | BPF_K, 0, 0, AF_UNIX),              # 12 AF_UNIX -> 15 else 14
        (BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW),              # 13 (unreachable)
        (BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW),              # 14 allow
        (BPF_RET | BPF_K, 0, 0, SECCOMP_RET_KILL_PROCESS),       # 15 kill
    ]
    jumps = {1: (13, 0), 3: (11, 0), 4: (10, 0), 5: (9, 0), 6: (1, 0), 7: (3, 6),
             9: (5, 0), 10: (4, 3), 12: (2, 1)}
    out = b""
    for i, (code, jt, jf, k) in enumerate(prog):
        jt, jf = jumps.get(i, (jt, jf))
        out += struct.pack("<HBBI", code, jt, jf, k)
    return out


def seccomp_filter_aarch64() -> bytes:
    """Deny-list BPF program for aarch64 (16 instructions, same layout as x86_64)."""
    prog = [
        (BPF_LD | BPF_W | BPF_ABS, 0, 0, OFF_ARCH),              # 0 load arch
        (BPF_JMP | BPF_JEQ | BPF_K, 0, 0, AUDIT_ARCH_AARCH64),   # 1 arch == aarch64 ? 2 : 15
        (BPF_LD | BPF_W | BPF_ABS, 0, 0, OFF_NR),                # 2 load syscall nr
        (BPF_JMP | BPF_JEQ | BPF_K, 0, 0, SYS_clone_a64),        # 3 clone -> 15
        (BPF_JMP | BPF_JEQ | BPF_K, 0, 0, SYS_clone3_a64),       # 4 clone3 -> 15
        (BPF_JMP | BPF_JEQ | BPF_K, 0, 0, SYS_ptrace_a64),       # 5 ptrace -> 15
        (BPF_JMP | BPF_JEQ | BPF_K, 0, 0, SYS_socket_a64),       # 6 socket -> 8
        (BPF_JMP | BPF_JEQ | BPF_K, 0, 0, SYS_socketpair_a64),   # 7 socketpair -> 11 else 14
        (BPF_LD | BPF_W | BPF_ABS, 0, 0, OFF_ARG0),              # 8 load domain
        (BPF_JMP | BPF_JEQ | BPF_K, 0, 0, AF_INET),              # 9 AF_INET -> 15
        (BPF_JMP | BPF_JEQ | BPF_K, 0, 0, AF_INET6),             # 10 AF_INET6 -> 15 else 14
        (BPF_LD | BPF_W | BPF_ABS, 0, 0, OFF_ARG0),              # 11 load domain
        (BPF_JMP | BPF_JEQ | BPF_K, 0, 0, AF_UNIX),              # 12 AF_UNIX -> 15 else 14
        (BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW),              # 13 (unreachable)
        (BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW),              # 14 allow
        (BPF_RET | BPF_K, 0, 0, SECCOMP_RET_KILL_PROCESS),       # 15 kill
    ]
    jumps = {1: (13, 0), 3: (11, 0), 4: (10, 0), 5: (9, 0), 6: (1, 0), 7: (3, 6),
             9: (5, 0), 10: (4, 3), 12: (2, 1)}
    out = b""
    for i, (code, jt, jf, k) in enumerate(prog):
        jt, jf = jumps.get(i, (jt, jf))
        out += struct.pack("<HBBI", code, jt, jf, k)
    return out


class SockFilter(ctypes.Structure):
    """struct sock_filter { __u16 code; __u8 jt; __u8 jf; __u32 k; }"""
    _fields_ = [("code", ctypes.c_uint16), ("jt", ctypes.c_uint8),
                ("jf", ctypes.c_uint8), ("k", ctypes.c_uint32)]


class SockFprog(ctypes.Structure):
    """struct sock_fprog { unsigned short len; struct sock_filter *filter; }"""
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.POINTER(SockFilter))]


def apply_seccomp() -> None:
    """Install the seccomp filter (x86_64 or aarch64). Raises LandlockError on failure."""
    machine = os.uname().machine
    if machine == "x86_64":
        prog = seccomp_filter()
    elif machine == "aarch64":
        prog = seccomp_filter_aarch64()
    else:
        raise LandlockError(f"seccomp filter unsupported on {machine}")
    libc = _libc()
    n = len(prog) // 8
    arr = (SockFilter * n)()
    for i in range(n):
        code, jt, jf, k = struct.unpack_from("<HBBI", prog, i * 8)
        arr[i] = SockFilter(code, jt, jf, k)
    fprog = SockFprog(n, arr)
    libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
    libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(fprog), 0, 0)


def apply_sandbox(tmpdir: str, *, read_paths: tuple[str, ...] = READ_PATHS,
                  install_seccomp: bool = True) -> str:
    """Apply Landlock + seccomp; fall back to seccomp-only if Landlock is unavailable.

    Returns "landlock+seccomp" or "seccomp-only". install_seccomp=False tests only the Landlock
    part and the fallback decision. Raises LandlockError if seccomp itself cannot be applied.
    """
    mode = "seccomp-only"
    try:
        landlock_ruleset(tmpdir, read_paths=read_paths)
        mode = "landlock+seccomp"
    except LandlockError as exc:
        print(f"warning: Landlock unavailable ({exc}); falling back to seccomp-only",
              file=sys.stderr)
    if install_seccomp:
        apply_seccomp()
    return mode
