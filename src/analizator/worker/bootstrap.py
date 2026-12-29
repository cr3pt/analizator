# FILE: src/analizator/worker/bootstrap.py
"""Worker entry point: `python -P -m analizator.worker.bootstrap <limits-json> <module> [params-json]`.

Order matters (SPEC 4.5): duplicate the IPC pipes, point fd 0/1 elsewhere (stray print() cannot
corrupt the protocol), apply rlimits, apply the OS sandbox, and only THEN import the worker module,
so the parser and everything it imports run restricted. The module must expose main(inp, out),
or main(inp, out, params) when params-json (a JSON object from the parent, <= MAX_PARAMS) is given.

Linux: Landlock + seccomp; macOS: Seatbelt (T-038). Both REQUIRED; failure = exit code 3 and
"sandbox error" on stderr (SPEC 4.6 p.4). The writable directory comes from ANALIZATOR_WORKER_TMP,
created by the supervisor for this run only.
Windows: AppContainer + Job applied by the parent at creation (worker/win); here only verified.
Other hosts: refused by worker.gate before anything else (fail closed).
"""
import importlib
import json
import os
import re
import sys

from analizator.worker.limits import Limits, apply_rlimits

_MODULE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*")
TMP_ENV = "ANALIZATOR_WORKER_TMP"
SANDBOX_EXIT = 3
# Set ONLY by the supervisor (it builds the worker environment from scratch) for --unsafe-no-sandbox.
NO_SANDBOX_ENV = "ANALIZATOR_WORKER_UNSAFE_NO_SANDBOX"
MAX_PARAMS = 64 * 1024
# Examiner-side directories (e.g. ClamAV signatures, libclamav) the sandbox may also read; set ONLY
# by the supervisor, os.pathsep-separated absolute paths.
READ_ENV = "ANALIZATOR_WORKER_READ"


def _clamav_db(module: str, params: dict[str, object] | None, reads: list[str]) -> str | None:
    """Only these ClamAV entry points need to resolve the already permitted database path."""
    if params is None:
        return None
    if module == "analizator.worker.tasks.clamav_check":
        cfg: object = params
    elif module == "analizator.worker.tasks.fs" and params.get("op") in ("scan", "archive_pdf"):
        cfg = params.get("clamav")
    elif module == "analizator.worker.tasks.documents" and params.get("tool") == "clamav":
        cfg = params.get("config")
    else:
        return None
    db = cfg.get("db") if isinstance(cfg, dict) else None
    return db if isinstance(db, str) and db in reads else None


def _sandbox(module: str = "", params: dict[str, object] | None = None) -> None:
    from analizator.worker.gate import require_worker_sandbox

    require_worker_sandbox()  # unknown host: fail closed, even with --unsafe-no-sandbox
    if sys.platform == "win32":  # applied by the parent at creation; verified here, no bypass
        from analizator.worker.win.verify import check_sandboxed

        check_sandboxed()
        return
    if os.environ.get(NO_SANDBOX_ENV) == "1":
        print("WARNING: worker sandbox disabled (--unsafe-no-sandbox)", file=sys.stderr)
        return
    from analizator.worker.sandbox_linux import LandlockError

    tmpdir = os.environ.get(TMP_ENV, "")
    if not tmpdir or not os.path.isabs(tmpdir):
        raise LandlockError(f"{TMP_ENV} is not set to an absolute path")
    extra = [p for p in os.environ.get(READ_ENV, "").split(os.pathsep) if p]
    if any(not os.path.isabs(p) for p in extra):
        raise LandlockError(f"{READ_ENV} must list absolute paths")
    if sys.platform == "darwin":
        from analizator.worker.sandbox_macos import apply_sandbox

        if db := _clamav_db(module, params, extra):
            apply_sandbox(tmpdir, extra, lookup_dir=db)
        else:
            apply_sandbox(tmpdir, extra)
    else:
        from analizator.worker.sandbox_linux import apply_sandbox

        apply_sandbox(tmpdir, extra)


def main(argv: list[str]) -> int:
    if len(argv) not in (3, 4) or not _MODULE.fullmatch(argv[2]):
        print("usage: bootstrap <limits-json> <module> [params-json]", file=sys.stderr)
        return 2
    limits = Limits.from_json(argv[1])
    params = None
    if len(argv) == 4:
        if len(argv[3]) > MAX_PARAMS or not isinstance(params := json.loads(argv[3]), dict):
            print("params must be a JSON object within MAX_PARAMS", file=sys.stderr)
            return 2
    inp = os.fdopen(os.dup(0), "rb")
    out = os.fdopen(os.dup(1), "wb")
    devnull = os.open(os.devnull, os.O_RDONLY)
    os.dup2(devnull, 0)
    os.close(devnull)
    os.dup2(2, 1)
    if sys.platform != "win32":  # Windows: the Job Object carries the limits (worker/win/spawn.py)
        apply_rlimits(limits)
    try:
        _sandbox(argv[2], params)
    except Exception as exc:  # noqa: BLE001 - any sandbox failure is a hard error
        print(f"sandbox error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return SANDBOX_EXIT
    if limits.stream_results:
        from analizator.worker.client import Channel

        # One supervisor-selected task per process. Never negotiated by the peer.
        Channel.stream_results = True
    module = importlib.import_module(argv[2])
    code = int(module.main(inp, out) if params is None else module.main(inp, out, params))
    out.flush()
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv))
