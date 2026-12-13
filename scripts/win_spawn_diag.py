# FILE: scripts/win_spawn_diag.py
"""Windows only (T-012e3b): which environment lets CreateProcessW start the AppContainer worker.
Run: .venv\\Scripts\\python -P scripts\\win_spawn_diag.py   Prints one line per variant."""
import os
import sys

from analizator.worker.win import launch
from analizator.worker.win.spawn import spawn


def _try(c: launch.Container, name: str, env: dict[str, str]) -> None:
    with launch.run_dir(c) as tmp:
        try:
            p = spawn([launch.interpreter(), *launch.PY_FLAGS, "-c", "print('ok')"], env, tmp, c.sid,
                      256 << 20, 10)
        except OSError as exc:
            print(f"{name}: CreateProcessW failed: {exc}")
            return
        p.stdin.close()
        out, err = p.stdout.read(), p.stderr.read()
        print(f"{name}: rc={p.wait(30)} out={out!r} err={err[-300:]!r}")
        p.close()


def main() -> int:
    with launch.container() as c:
        print("folder:", c.folder)
        with launch.run_dir(c) as tmp:
            base = launch.worker_env(tmp)
        _try(c, "worker_env", base)
        _try(c, "full parent env", dict(os.environ))
    return 0


if __name__ == "__main__":
    sys.exit(main())
