"""Worker entry point: `python -m analizator.worker.bootstrap <limits-json> <module>`.

Order matters: duplicate the IPC pipes, point fd 0/1 elsewhere (stray print() cannot corrupt the
protocol), apply rlimits, apply sandbox (Linux: Landlock; Windows: AppContainer+Job), and only
THEN import the worker module, so parser code and its imports run under the limits and the sandbox.
The module must expose main(inp, out) -> int.

Decision (2026-11-29): Landlock is REQUIRED on Linux (hard error if unavailable). We do NOT fall
back to seccomp-only, because that would silently weaken isolation (no filesystem path control,
no TCP control). apply_sandbox() with fallback remains available for future opt-in use.
"""
import importlib
import os
import re
import sys

from analizator.worker.limits import Limits, apply_rlimits

_MODULE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*")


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
        if sys.platform.startswith("linux"):
            from analizator.worker.sandbox_linux import landlock_ruleset
            module_file = importlib.import_module(argv[2]).__file__
            tmpdir = os.path.dirname(os.path.abspath(module_file)) if module_file else "/tmp"
            landlock_ruleset(tmpdir)
        elif sys.platform.startswith("win"):
            from analizator.worker.sandbox_windows import apply_sandbox
            module_file = importlib.import_module(argv[2]).__file__
            tmpdir = os.path.dirname(os.path.abspath(module_file)) if module_file else os.environ.get("TEMP", "C:\\Windows\\Temp")
            apply_sandbox(tmpdir)
    except Exception as exc:  # noqa: BLE001 - sandbox failure is a hard error, not a warning
        print(f"sandbox error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 3
    code = int(importlib.import_module(argv[2]).main(inp, out))
    out.flush()
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv))
