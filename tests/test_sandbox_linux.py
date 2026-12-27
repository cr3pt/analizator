# FILE: tests/test_sandbox_linux.py
import os
import struct
import subprocess
import sys
import textwrap

import pytest

from analizator.worker import sandbox_linux as sl

SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux sandbox")
KILL, ALLOW = sl.SECCOMP_RET_KILL_PROCESS, sl.SECCOMP_RET_ALLOW


def run_bpf(prog: bytes, nr: int, arch: int, *args: int) -> int:
    """Minimal interpreter for the instructions the filter uses (ld abs, jeq, jge, ret)."""
    insns = [struct.unpack_from("=HBBI", prog, i) for i in range(0, len(prog), 8)]
    data = {sl.OFF_NR: nr, sl.OFF_ARCH: arch,
            **{16 + 8 * i: value for i, value in enumerate((*args, *([0] * (6 - len(args)))))}}
    acc, pc = 0, 0
    while True:
        code, jt, jf, k = insns[pc]
        if code == sl.BPF_LD_W_ABS:
            acc, pc = data[k], pc + 1
        elif code == sl.BPF_JEQ_K:
            pc += 1 + (jt if acc == k else jf)
        elif code == sl.BPF_JGE_K:
            pc += 1 + (jt if acc >= k else jf)
        elif code == sl.BPF_RET_K:
            return k
        else:
            raise AssertionError(f"unexpected opcode {code:#x}")


@pytest.mark.parametrize("machine", sorted(sl.ARCHES))
def test_filter_allows_ordinary_syscalls_and_kills_denied_ones(machine):
    arch, numbers = sl.ARCHES[machine]
    prog = sl.seccomp_program(machine)
    for name in ("read", "write", "openat", "mmap", "exit_group"):
        nr = {"read": 0, "write": 1, "openat": 257, "mmap": 9, "exit_group": 231}[name]
        if machine == "aarch64":
            nr = {"read": 63, "write": 64, "openat": 56, "mmap": 222, "exit_group": 94}[name]
        assert run_bpf(prog, nr, arch) == ALLOW, name
    for name, nr in numbers.items():
        assert run_bpf(prog, nr, arch) == KILL, name


@pytest.mark.parametrize("machine", sorted(sl.ARCHES))
def test_filter_kills_foreign_arch(machine):
    other = next(a for m, (a, _) in sl.ARCHES.items() if m != machine)
    assert run_bpf(sl.seccomp_program(machine), 0, other) == KILL


def test_filter_kills_x32_abi_on_x86_64():
    arch, _ = sl.ARCHES["x86_64"]
    assert run_bpf(sl.seccomp_program("x86_64"), sl.X32_SYSCALL_BIT | 0, arch) == KILL


def test_unknown_machine_is_an_error():
    with pytest.raises(sl.LandlockError):
        sl.seccomp_program("riscv64")


def test_ruleset_attr_follows_abi():
    assert len(sl.ruleset_attr(1)) == 8 and len(sl.ruleset_attr(4)) == 16
    assert len(sl.ruleset_attr(6)) == 24 and len(sl.ruleset_attr(8)) == 24
    assert sl.handled_fs(1) == (1 << 13) - 1
    assert sl.handled_fs(5) == (1 << 16) - 1
    with pytest.raises(sl.LandlockError):
        sl.handled_fs(0)


def test_python_read_paths_exclude_cwd_and_relative(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "path", ["", ".", str(tmp_path), *sys.path])
    paths = sl.python_read_paths()
    assert str(tmp_path) not in paths and "" not in paths and "." not in paths
    assert all(os.path.isabs(p) for p in paths)


def probe(tmp_path, code: str) -> subprocess.CompletedProcess[str]:
    """Run code in a fresh interpreter after apply_sandbox(tmpdir)."""
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    script = textwrap.dedent(f"""
        import os, sys
        from analizator.worker.sandbox_linux import apply_sandbox
        print(apply_sandbox({str(work)!r}), flush=True)
    """) + textwrap.dedent(code)
    return subprocess.run([sys.executable, "-P", "-c", script], cwd=str(work), capture_output=True,
                          text=True, timeout=30, env={**os.environ, "PYTHONPATH": SRC}, check=False)


def _landlock_available() -> bool:
    try:
        return sl.landlock_abi() >= 1
    except sl.LandlockError:
        return False


needs_landlock = pytest.mark.skipif(
    not sys.platform.startswith("linux") or not _landlock_available(), reason="no Landlock")


@needs_landlock
def test_sandbox_allows_tmpdir_and_imports_but_denies_outside(tmp_path):
    outside = tmp_path / "outside.txt"
    res = probe(tmp_path, f"""
        open("inside.txt", "w").write("ok")
        import json, zoneinfo  # stdlib still importable
        for target in ({str(outside)!r}, "/etc/hostname"):
            try:
                open(target, "a").close()
                print("WRITE-ALLOWED", target)
            except PermissionError:
                pass
        try:
            os.listdir("/home")
            print("READ-ALLOWED")
        except PermissionError:
            pass
        import resource
        resource.setrlimit(resource.RLIMIT_CORE, resource.getrlimit(resource.RLIMIT_CORE))  # own limits: fine
        print("done")
    """)
    assert res.returncode == 0, res.stderr
    assert res.stdout.startswith("landlock-abi") and res.stdout.rstrip().endswith("done")
    assert "ALLOWED" not in res.stdout
    assert not outside.exists() and (tmp_path / "work" / "inside.txt").read_text() == "ok"


@needs_landlock
@pytest.mark.parametrize("code", [
    "import socket; socket.socket(socket.AF_INET, socket.SOCK_STREAM)",
    "import socket; socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)",
    "import socket; socket.socketpair()",
    "os.fork()",
    "os.execv('/bin/true', ['true'])",
    "import threading; threading.Thread(target=print).start()",
    "import resource; resource.prlimit(os.getppid(), resource.RLIMIT_CPU, (1, 1))",  # would kill it
    "import ctypes; ctypes.CDLL(None).shmget(0, 4096, 0o1600)",
    "import ctypes; ctypes.CDLL(None).msgget(0, 0o1600)",
])
def test_seccomp_kills_network_process_creation_and_exec(tmp_path, code):
    res = probe(tmp_path, code + "\nprint('SURVIVED')")
    assert res.stdout.startswith("landlock-abi"), res.stderr
    assert "SURVIVED" not in res.stdout
    assert res.returncode == -31  # SIGSYS


@needs_landlock
@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="needs root to show the drop")
def test_root_worker_loses_capabilities(tmp_path):
    victim = tmp_path / "work" / "victim.txt"
    res = probe(tmp_path, f"""
        open({str(victim)!r}, "w").write("x")
        try:
            os.chown({str(victim)!r}, 12345, 12345)  # CAP_CHOWN
            print("CHOWN-ALLOWED")
        except PermissionError:
            pass
        print("done")
    """)
    assert res.returncode == 0, res.stderr
    assert "ALLOWED" not in res.stdout and res.stdout.rstrip().endswith("done")
    assert victim.stat().st_uid == 0


def test_deny_list_covers_documented_escapes():
    must = {"init_module", "finit_module", "delete_module", "open_by_handle_at", "fsopen", "move_mount",
            "mount_setattr", "pidfd_getfd", "clock_settime", "settimeofday", "reboot", "chroot"}
    for machine, (_, numbers) in sl.ARCHES.items():
        assert must <= set(numbers), machine
        assert len(set(numbers.values())) == len(numbers), f"duplicate syscall number on {machine}"
    assert {"iopl", "ioperm"} <= set(sl.ARCHES["x86_64"][1])
