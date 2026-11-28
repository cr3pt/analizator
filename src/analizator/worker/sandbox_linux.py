"""Linux isolation for the parser worker (SPEC 4.5, T-012e2).

Landlock: filesystem access control (deny default, allow read of libs, write only in tmpdir).
Landlock ABI >= 4 also covers TCP bind/connect; we deny all network by not adding any net rule.
Seccomp: blocks UDP (Landlock does not cover it), clone (fork), ptrace, and other dangerous
syscalls. Together: defense in depth (Landlock for paths/TCP, seccomp for UDP/syscalls).

Limitations: Landlock is per-process (not inherited), so it must be applied in the worker before
importing the parser module. UDP is not covered by Landlock (ABI 4 covers TCP only); seccomp is
the second layer, but a full BPF filter is complex and is intentionally not implemented here.
"""
from __future__ import annotations

import ctypes
import os
import struct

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
    """Landlock is unavailable, unsupported, or the ruleset could not be applied."""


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


def seccomp_filter() -> bytes:
    """Not implemented: a full BPF program is required (arch check, comparisons, jumps)."""
    raise NotImplementedError("seccomp BPF filter requires a full BPF program; see kernel docs")
