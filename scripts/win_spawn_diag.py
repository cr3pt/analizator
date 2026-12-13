# FILE: scripts/win_spawn_diag.py
"""Windows only (T-012e3b): which sandbox setting stops the AppContainer worker from starting.
Run: .venv\\Scripts\\python -P scripts\\win_spawn_diag.py   Prints one line per variant."""
import os
import sys

from analizator.worker.win import appcontainer, launch
from analizator.worker.win.spawn import MITIGATIONS, spawn

WHOAMI = os.path.join(os.environ.get("SYSTEMROOT", r"C:\Windows"), "System32", "whoami.exe")
VARIANTS = {  # name: (mitigations, ui_limits, no_window, detached)
    "full, console": (MITIGATIONS, 0xFF, False, False),
    "full, detached": (MITIGATIONS, 0xFF, False, True),
    "no mitigations, console": (0, 0xFF, False, False),
    "no UI limits, console": (MITIGATIONS, 0, False, False),
    "full without win32k lockdown": (MITIGATIONS & ~(1 << 28), 0xFF, False, False),
    "full without dynamic-code ban": (MITIGATIONS & ~(1 << 36), 0xFF, False, False),
    "full, CREATE_NO_WINDOW (known bad)": (MITIGATIONS, 0xFF, True, False),
}


def _try(c: launch.Container, name: str, argv: list[str], opts: tuple[int, int, bool, bool]) -> None:
    with launch.run_dir(c) as tmp:
        try:
            p = spawn(argv, launch.worker_env(tmp), tmp, c.sid, 256 << 20, 10,
                      mitigations=opts[0], ui_limits=opts[1], no_window=opts[2], detached=opts[3])
        except OSError as exc:
            print(f"{name}: CreateProcessW failed: {exc}")
            return
        p.stdin.close()
        out, err = p.stdout.read(), p.stderr.read()
        print(f"{name}: rc={p.wait(30):#x} out={out[-120:]!r} err={err[-300:]!r}")
        p.close()


def main() -> int:
    with launch.container() as c:
        print("folder:", c.folder, "granted now:", c.granted)
        print("runtime dirs:", appcontainer.runtime_dirs(launch.pythonpath()))
        print("interpreter:", launch.interpreter(), "->", os.path.realpath(launch.interpreter()))
        py = [launch.interpreter(), *launch.PY_FLAGS, "-c", "import ctypes, _ctypes; print('ok')"]
        for name, opts in VARIANTS.items():
            _try(c, f"whoami / {name}", [WHOAMI], opts)
            _try(c, f"python / {name}", py, opts)
        _try(c, "python realpath / full", [os.path.realpath(py[0]), *py[1:]], VARIANTS["full, console"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
