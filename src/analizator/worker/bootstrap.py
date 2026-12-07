# FILE: src/analizator/worker/bootstrap.py
"""Worker entry point: `python -P -m analizator.worker.bootstrap <limits-json> <module>`.

Order matters (SPEC 4.5): duplicate the IPC pipes, point fd 0/1 elsewhere (stray print() cannot
corrupt the protocol), apply rlimits, apply the OS sandbox, and only THEN import the worker module,
so the parser and everything it imports run restricted. The module must expose main(inp, out).

Linux: Landlock + seccomp are REQUIRED; failure = exit code 3 and "sandbox error" on stderr
(SPEC 4.6 p.4). The writable directory comes from ANALIZATOR_WORKER_TMP, created by the
supervisor for this run only. macOS: no OS sandbox for the CLI (decision "option B", PLAN T-012e).
Windows: not supported (deferred, PLAN T-012e3); apply_rlimits raises UnsupportedPlatform.
"""
import importlib
import os
import re
import sys

from analizator.worker.limits import Limits, apply_rlimits

_MODULE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*")
TMP_ENV = "ANALIZATOR_WORKER_TMP"
SANDBOX_EXIT = 3


def _sandbox() -> None:
    if not sys.platform.startswith("linux"):
        return
    from analizator.worker.sandbox_linux import LandlockError, apply_sandbox

    tmpdir = os.environ.get(TMP_ENV, "")
    if not tmpdir or not os.path.isabs(tmpdir):
        raise LandlockError(f"{TMP_ENV} is not set to an absolute path")
    apply_sandbox(tmpdir)


def main(argv: list[str]) -> int:
    if len(argv) != 3 or not _MODULE.fullmatch(argv[2]):
        print("usage: bootstrap <limits-json> <module>", file=sys.stderr)
        return 2
    limits = Limits.from_json(argv[1])
    inp = os.fdopen(os.dup(0), "rb")
    out = os.fdopen(os.dup(1), "wb")
    devnull = os.open(os.devnull, os.O_RDONLY)
    os.dup2(devnull, 0)
    os.close(devnull)
    os.dup2(2, 1)
    apply_rlimits(limits)
    try:
        _sandbox()
    except Exception as exc:  # noqa: BLE001 - any sandbox failure is a hard error
        print(f"sandbox error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return SANDBOX_EXIT
    code = int(importlib.import_module(argv[2]).main(inp, out))
    out.flush()
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv))
