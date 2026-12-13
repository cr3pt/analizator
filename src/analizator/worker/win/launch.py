# FILE: src/analizator/worker/win/launch.py
"""Glue for starting a sandboxed Python worker on Windows (T-012e3b). Import only on win32.

The interpreter is the BASE python.exe: a venv's python.exe is a launcher that starts a second
process, which the child-process policy (correctly) forbids. Packages come via PYTHONPATH.
"""
import os
import sys
import tempfile
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass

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
def container() -> Iterator[Container]:
    with appcontainer.profile_sid() as sid:
        changed = appcontainer.ensure_runtime_readable(sid, appcontainer.runtime_dirs(pythonpath()))
        yield Container(sid, appcontainer.folder(sid), tuple(changed))


def run_dir(c: Container) -> tempfile.TemporaryDirectory[str]:
    """Per-run directory inside the container folder (inherits its ACL and Low label)."""
    return tempfile.TemporaryDirectory(prefix="w-", dir=c.folder)


# CreateProcessW for an AppContainer rewrites these to the container folder and fails with
# ERROR_ENVVAR_NOT_FOUND (203) when the block lacks them (seen on Windows 11, 2026-12-13).
_PROFILE_VARS = ("USERPROFILE", "LOCALAPPDATA", "APPDATA")


def worker_env(tmpdir: str, extra: Mapping[str, str] | None = None) -> dict[str, str]:
    env = {"SYSTEMROOT": os.environ.get("SYSTEMROOT", r"C:\Windows"), "TMP": tmpdir, "TEMP": tmpdir,
           "PYTHONPATH": os.pathsep.join(pythonpath()), "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}
    env.update({v: os.environ[v] for v in _PROFILE_VARS if os.environ.get(v)})
    env.update(extra or {})
    return env


def start(c: Container, args: Sequence[str], tmpdir: str, memory_bytes: int, cpu_seconds: int,
          extra_env: Mapping[str, str] | None = None) -> SandboxedProcess:
    """python <PY_FLAGS> <args> in the container, cwd = tmpdir."""
    argv = [interpreter(), *PY_FLAGS, *args]
    return spawn(argv, worker_env(tmpdir, extra_env), tmpdir, c.sid, memory_bytes, cpu_seconds)
