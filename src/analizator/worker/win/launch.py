# FILE: src/analizator/worker/win/launch.py
"""Glue for starting a sandboxed Python worker on Windows (T-012e3b). Import only on win32.

The interpreter is the BASE python.exe: a venv's python.exe is a launcher that starts a second
process, which the child-process policy (correctly) forbids. Packages come via PYTHONPATH.
"""
import os
import secrets
import shutil
import sys
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

from analizator.worker.win import appcontainer
from analizator.worker.win.spawn import SandboxedProcess, spawn

PY_FLAGS = ("-X", "utf8", "-s", "-B", "-P")


@dataclass(frozen=True, slots=True)
class Container:
    sid: int
    folder: str  # low-integrity, writable by the container
    granted: tuple[str, ...]  # runtime directories whose ACL this call changed


def interpreter() -> str:
    return str(getattr(sys, "_base_executable", "") or sys.executable)


def pythonpath() -> list[str]:
    return [p for p in sys.path if p and os.path.isabs(p) and os.path.isdir(p)]


@contextmanager
def container(extra_dirs: Sequence[str] = ()) -> Iterator[Container]:
    """extra_dirs: more import roots the worker must read (supervisor's extra_pythonpath)."""
    with appcontainer.profile_sid() as sid:
        dirs = appcontainer.runtime_dirs([*pythonpath(), *extra_dirs])
        changed = appcontainer.ensure_runtime_readable(sid, dirs)
        yield Container(sid, appcontainer.folder(sid), tuple(changed))


@contextmanager
def run_dir(c: Container) -> Iterator[str]:
    """Per-run directory inside the container folder, inheriting its ACL and Low label.
    Not tempfile.mkdtemp: its mode 0o700 sets an owner-only DACL on Windows (Python 3.13+),
    which locks the container out of its own directory."""
    path = os.path.join(c.folder, "w-" + secrets.token_hex(8))
    os.mkdir(path)  # default mode = inherit
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


# CreateProcessW for an AppContainer rewrites these to the container folder and fails with
# ERROR_ENVVAR_NOT_FOUND (203) when the block lacks them (seen on Windows 11, 2026-12-13).
_PROFILE_VARS = ("USERPROFILE", "LOCALAPPDATA", "APPDATA")


def worker_env(tmpdir: str, extra: Mapping[str, str] | None = None) -> dict[str, str]:
    env = {"SYSTEMROOT": os.environ.get("SYSTEMROOT", r"C:\Windows"), "TMP": tmpdir, "TEMP": tmpdir,
           "PYTHONPATH": os.pathsep.join(pythonpath()), "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}
    env.update({v: os.environ[v] for v in _PROFILE_VARS if os.environ.get(v)})
    env.update(extra or {})
    return env


def starter(c: Container) -> Callable[[list[str], dict[str, str], str, Any], SandboxedProcess]:
    """Popen replacement for supervisor._run: same cmd/env/cwd, started inside the container.
    The venv launcher in cmd[0] is replaced by the base interpreter; PATH/LANG/TMPDIR are dropped."""

    def run(cmd: list[str], env: dict[str, str], cwd: str, limits: Any) -> SandboxedProcess:
        full = worker_env(cwd)
        full["PYTHONPATH"] = os.pathsep.join(p for p in (env.get("PYTHONPATH"), full["PYTHONPATH"]) if p)
        full.update({k: v for k, v in env.items() if k not in ("PATH", "LANG", "TMPDIR", "PYTHONPATH")})
        exe = interpreter() if cmd[0] == sys.executable else cmd[0]
        return spawn([exe, *cmd[1:]], full, cwd, c.sid,
                     limits.memory_bytes if limits.enforce_memory else None, limits.cpu_seconds)

    return run


def start(c: Container, args: Sequence[str], tmpdir: str, memory_bytes: int, cpu_seconds: int,
          extra_env: Mapping[str, str] | None = None) -> SandboxedProcess:
    """python <PY_FLAGS> <args> in the container, cwd = tmpdir."""
    argv = [interpreter(), *PY_FLAGS, *args]
    return spawn(argv, worker_env(tmpdir, extra_env), tmpdir, c.sid, memory_bytes, cpu_seconds)
