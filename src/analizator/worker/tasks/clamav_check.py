# FILE: src/analizator/worker/tasks/clamav_check.py
"""Load a ClamAV signature directory with libclamav inside the sandboxed worker (T-046b).

Used by `rules update clamav` (downloaded signature files are untrusted input to libclamav's
parsers) and by `rules verify`-style checks. Params: {"lib", "db"} (absolute paths that the
parent put on the sandbox read list). One artifact: clamav_db {"engine", "signatures", "databases"},
databases = {file: {"version", "signatures", "built"}} from the 512-byte header of each .cvd/.cld.
"""
import os
from typing import Any, BinaryIO

from analizator import __version__
from analizator.contracts.types import Artifact
from analizator.worker.client import Channel

MODULE = "worker.clamav_check"
MAX_DBS = 64


def header(path: str) -> dict[str, Any] | None:
    """'ClamAV-VDB:<built>:<version>:<signatures>:<flevel>:...' (CVD/CLD header), else None."""
    with open(path, "rb") as fh:
        f = fh.read(512).decode("ascii", "replace").split(":")
    if len(f) < 4 or f[0] != "ClamAV-VDB" or not f[2].isdigit() or not f[3].isdigit():
        return None
    return {"version": int(f[2]), "signatures": int(f[3]), "built": f[1].strip()[:40]}


def headers(db: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name in sorted(os.listdir(db))[:1000]:
        if name.lower().endswith((".cvd", ".cld")) and len(out) < MAX_DBS:
            if (h := header(os.path.join(db, name))) is not None:
                out[name[:64]] = h
    return out


def run(ch: Channel, params: Any, tmpdir: str) -> None:
    from analizator.detect.clamav_lib import Engine
    from analizator.plugins.standard.clamav_scan import validate

    cfg = validate(params)
    engine = Engine(cfg["lib"], cfg["db"], tmpdir, certs=cfg.get("certs"))
    try:
        ch.artifact(Artifact(MODULE, "clamav_db", "/", None,
                             {"engine": engine.version, "signatures": engine.signatures,
                              "databases": headers(cfg["db"])}))
    finally:
        engine.close()


def main(inp: BinaryIO, out: BinaryIO, params: Any = None) -> int:
    from analizator.worker.bootstrap import TMP_ENV

    ch = Channel(inp, out)
    ch.hello("analizator.worker.tasks.clamav_check", __version__)
    try:
        run(ch, params, os.environ[TMP_ENV])
    except Exception as exc:  # noqa: BLE001 - reported to the parent, which decides
        ch.error(f"clamav check failed: {type(exc).__name__}: {exc}"[:1000])
        ch.done()
        return 1
    ch.done()
    return 0
