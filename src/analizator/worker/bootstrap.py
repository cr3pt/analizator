"""Worker entry point: `python -m analizator.worker.bootstrap <limits-json> <module>`.

Order matters: duplicate the IPC pipes, point fd 0/1 elsewhere (stray print() cannot corrupt the
protocol), apply rlimits, and only THEN import the worker module, so parser code and its imports
run under the limits. The module must expose main(inp, out) -> int.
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
    code = int(importlib.import_module(argv[2]).main(inp, out))
    out.flush()
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv))
