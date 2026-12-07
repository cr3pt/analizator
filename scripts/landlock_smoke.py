# FILE: scripts/landlock_smoke.py
"""Landlock + seccomp smoke test on a real kernel (T-012e4.2). Exit 0 = sandbox works.

The sandbox is irreversible, so it is applied in a forked child; the parent cleans up.
"""
import os
import shutil
import sys
import tempfile

from analizator.worker.sandbox_linux import LandlockError, apply_sandbox


def child(tmpdir: str, outside: str) -> int:
    try:
        mode = apply_sandbox(tmpdir)
    except LandlockError as exc:
        print(f"FAIL: sandbox unavailable: {exc}", file=sys.stderr)
        return 1
    with open(os.path.join(tmpdir, "allowed.txt"), "w") as fh:
        fh.write("ok")
    try:
        open(os.path.join(outside, "denied.txt"), "w").close()
    except PermissionError:
        print(f"OK: {mode}", flush=True)
        return 0
    print("FAIL: write outside tmpdir was allowed", file=sys.stderr)
    return 1


def main() -> int:
    tmpdir = tempfile.mkdtemp(prefix="landlock-smoke-")
    outside = tempfile.mkdtemp(prefix="landlock-smoke-out-")
    try:
        pid = os.fork()
        if pid == 0:
            os._exit(child(tmpdir, outside))
        _, status = os.waitpid(pid, 0)
        return os.waitstatus_to_exitcode(status)
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
        shutil.rmtree(outside, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
