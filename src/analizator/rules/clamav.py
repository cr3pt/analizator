# FILE: src/analizator/rules/clamav.py
"""ClamAV signatures (T-046b): install with the selected freshclam, check in the worker, resolve for scan.

`rules update clamav` runs freshclam (the official updater: mirrors, CDN etiquette, incremental
.cdiff updates, signature checks) into a staging copy of the installed set, then has the sandboxed
worker load the result with libclamav before it is swapped in. `scan --clamav` accepts:
installed[:clamav] (this store), system (the selected freshclam directory) or a directory.
"""
import getpass
import os
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from analizator.detect.clamav_lib import certs_dir, db_files, find_library
from analizator.worker.limits import Limits

TASK = "analizator.worker.tasks.clamav_check"
SYSTEM = "system"
CHECK_LIMITS = Limits(memory_bytes=6 << 30, cpu_seconds=900, wall_seconds=1200.0, max_artifacts=10,
                      max_file_bytes=4 << 30)
FRESHCLAM_TIMEOUT = 3600
SYSTEM_DBS = ("/opt/homebrew/var/lib/clamav", "/usr/local/var/lib/clamav", "/var/lib/clamav", "/var/clamav",
              "/usr/local/share/clamav", r"C:\Program Files\ClamAV\database", r"C:\ProgramData\ClamAV")
_FRESHCLAM = ("/opt/homebrew/bin/freshclam", "/usr/local/bin/freshclam", "/usr/bin/freshclam",
              r"C:\Program Files\ClamAV\freshclam.exe")
KEEP = ("freshclam.dat",)  # freshclam's state (mirror cool-down, UUID): kept between updates


def system_db() -> str:
    for cand in SYSTEM_DBS:
        try:
            db_files(cand)
            return cand
        except ValueError:
            continue
    raise ValueError("no ClamAV signatures found on this host (run freshclam, or "
                     "`analizator rules update clamav`)")


def freshclam_path() -> str:
    if sys.platform == "darwin":
        from analizator.rules.clamav_runtime import locate, root

        return str(locate(root()).updater)
    found = shutil.which("freshclam") or next((c for c in _FRESHCLAM if os.path.isfile(c)), None)
    if not found:
        raise RuntimeError("freshclam (part of ClamAV) is not installed; install ClamAV "
                           "(macOS: brew install clamav; Debian/Ubuntu: apt install clamav-freshclam; "
                           "Windows: ClamAV MSI)")
    return found


def config(lib: str, db: str, max_size: int | None = None) -> dict[str, Any]:
    cfg: dict[str, Any] = {"lib": lib, "db": os.path.abspath(db)}
    if certs := certs_dir():
        cfg["certs"] = certs
    if max_size is not None:
        cfg["max_size"] = max_size
    return cfg


def check_in_worker(cfg: dict[str, Any], sandbox: bool = True) -> dict[str, Any]:
    """Load the signatures with libclamav in the sandboxed worker: {"engine", "signatures"}."""
    from analizator.plugins.standard.clamav_scan import read_dirs
    from analizator.worker.supervisor import run_worker

    def no_reads(req: object) -> bytes:
        raise ValueError("the ClamAV check worker reads no evidence")

    res = run_worker(TASK, CHECK_LIMITS, no_reads, params=cfg, sandbox=sandbox,  # type: ignore[arg-type]
                     read_dirs=read_dirs(cfg))
    info = next((a.data for a in res.artifacts if a.kind == "clamav_db"), None)
    if res.status != "ok" or info is None:
        last = res.stderr_tail.strip().splitlines()[-6:] or [res.detail]
        detail = "; ".join([*res.errors[-3:], *last])
        clean = "".join(c if c.isprintable() else " " for c in detail)
        raise RuntimeError(f"ClamAV check worker {res.status}: {clean[-1600:]}")
    sigs, engine = info.get("signatures"), info.get("engine")
    if type(sigs) is not int or sigs <= 0 or not isinstance(engine, str):
        raise RuntimeError("ClamAV loaded no signatures")
    dbs = info.get("databases") if isinstance(info.get("databases"), dict) else {}
    return {"signatures": sigs, "engine": engine[:32], "databases": dbs}


def _freshclam_conf(path: Path, datadir: Path) -> None:
    lines = ["DatabaseMirror database.clamav.net", f"DatabaseDirectory {datadir}", "Bytecode yes",
             "ConnectTimeout 60", "ReceiveTimeout 0"]
    if sys.platform == "darwin":
        lines.append(f"CVDCertsDirectory {certs_dir()}")
    if sys.platform != "win32":  # as root freshclam would switch to the "clamav" user
        lines.append(f"DatabaseOwner {getpass.getuser()}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def run_freshclam(staged: Path, previous: Path | None, say: Callable[[str], None]) -> str:
    """Fill staged (starting from the previous set, so freshclam can fetch .cdiff only). Its log."""
    exe = freshclam_path()
    if previous is not None and previous.is_dir():
        for f in previous.iterdir():
            if f.is_file():
                shutil.copy2(f, staged / f.name)
    conf = staged.parent / f".freshclam-{os.getpid()}.conf"
    _freshclam_conf(conf, staged)
    say(f"clamav: running {exe} (database.clamav.net)")
    try:
        env = ({k: v for k, v in os.environ.items() if not k.startswith(("DYLD_", "LD_"))}
               if sys.platform == "darwin" else None)
        proc = subprocess.run([exe, f"--config-file={conf}", f"--datadir={staged}", "--stdout"],
                              capture_output=True, text=True, timeout=FRESHCLAM_TIMEOUT, check=False, env=env)
    finally:
        conf.unlink(missing_ok=True)
    log = (proc.stdout + proc.stderr)[-4000:]
    if proc.returncode not in (0, 1):  # 1 = already up to date
        raise RuntimeError(f"freshclam failed (exit {proc.returncode}): {" | ".join(log.strip().splitlines()[-3:])}")
    for f in staged.iterdir():  # leftovers of an interrupted run are not part of the set
        if f.is_dir():
            shutil.rmtree(f, ignore_errors=True)
    return log


def build_clamav(staged: Path, previous: Path | None, sandbox: bool, say: Callable[[str], None]) -> dict[str, Any]:
    if sys.platform == "darwin":
        from analizator.rules.clamav_runtime import ensure

        ensure(say)
    run_freshclam(staged, previous, say)
    db_files(str(staged))
    cfg = config(find_library(), str(staged))
    try:
        checked = check_in_worker(cfg, sandbox)
    except RuntimeError as exc:
        detail = str(exc)
        if "Invalid CVD file path" in detail and ("Operation not permitted" in detail or "Permission denied" in detail):
            # A path denied by the OS is not evidence of a damaged database.
            raise
        # Retry only a named, inherited database and only once. Never modify the live store.
        candidates = [f for f in staged.iterdir() if f.name in {"daily.cvd", "daily.cld"}
                      and str(f) in str(exc) and previous is not None and (previous / f.name).is_file()]
        if "Broken or not a CVD file" not in str(exc) or len(candidates) != 1:
            raise
        bad = candidates[0]
        say(f"clamav: re-fetching {bad.name} after failed validation")
        bad.unlink()
        (staged / (bad.name + ".sign")).unlink(missing_ok=True)
        run_freshclam(staged, None, say)
        if not any((staged / name).is_file() for name in ("daily.cvd", "daily.cld")):
            raise RuntimeError("freshclam did not restore the daily database") from exc
        checked = check_in_worker(cfg, sandbox)
    return {"version": version(checked["databases"]), **checked,
            "checked_in": "worker" if sandbox else "worker (no sandbox)"}


def version(dbs: dict[str, Any]) -> str:
    """'daily 27850, main 62, bytecode 339' from the worker's header report."""
    parts = [f"{n.rsplit('.', 1)[0]} {h.get('version')}" for n, h in sorted(dbs.items()) if isinstance(h, dict)]
    return ", ".join(parts)[:120] or "custom"
