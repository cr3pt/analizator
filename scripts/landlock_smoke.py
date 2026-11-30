"""Landlock smoke-test: verify filesystem isolation works (T-012e4.2)."""
import os
import sys
import tempfile

from analizator.worker.sandbox_linux import LandlockError, landlock_ruleset


def main() -> int:
    try:
        with tempfile.TemporaryDirectory() as tmpdir:
            landlock_ruleset(tmpdir)
            inside = os.path.join(tmpdir, "allowed.txt")
            with open(inside, "w") as f:
                f.write("ok")
            outside = "/tmp/landlock_smoke_denied.txt"
            try:
                with open(outside, "w") as f:
                    f.write("should fail")
            except PermissionError:
                pass
            else:
                print("FAIL: write outside tmpdir was allowed", file=sys.stderr)
                return 1
            print("Landlock smoke-test OK")
            return 0
    except LandlockError as exc:
        print(f"FAIL: Landlock unavailable: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
