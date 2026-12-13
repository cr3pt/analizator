# FILE: src/analizator/worker/tasks/yara_compile.py
"""Compile downloaded (untrusted) YARA sources inside the sandboxed worker (T-042b).

Input: files src-NNNN.yar in the per-run directory (written by the parent). The worker cannot write
files (RLIMIT_FSIZE=0), so the serialized rules travel back as base64 chunks in artifacts:
- yara_error {"file": N, "error": str}: source N did not compile and was skipped (at most MAX_ERRORS)
- yarc_chunk {"seq": i, "b64": str}: piece i of the serialized rules
- yara_built {"files_ok", "files_failed", "rules", "size", "sha256", "chunks"}: last artifact
"""
import base64
import hashlib
import io
import os
import re
from typing import Any, BinaryIO

from analizator import __version__
from analizator.contracts.types import Artifact
from analizator.worker.client import Channel

MODULE = "worker.yara_compile"
SOURCE = re.compile(r"src-(\d{4,6})\.yar")
CHUNK = 512 * 1024  # base64 of 512 KiB fits MAX_ARTIFACT_JSON (1 MiB)
MAX_ERRORS = 200


def _sources(tmpdir: str) -> list[tuple[int, str]]:
    found = sorted((int(m.group(1)), n) for n in os.listdir(tmpdir) if (m := SOURCE.fullmatch(n)))
    if not found:
        raise ValueError("no YARA sources given")
    return found


def run(ch: Channel, tmpdir: str) -> None:
    import yara_x

    comp, ok, failed = yara_x.Compiler(), 0, 0
    for idx, name in _sources(tmpdir):
        with open(os.path.join(tmpdir, name), encoding="utf-8", errors="replace") as fh:
            src = fh.read()
        try:
            comp.add_source(src, origin=f"source {idx}")
            ok += 1
        except yara_x.CompileError as exc:
            failed += 1
            if failed <= MAX_ERRORS:
                ch.artifact(Artifact(MODULE, "yara_error", f"/{name}", None,
                                     {"file": idx, "error": str(exc).splitlines()[0][:500]}))
    if not ok:
        raise ValueError("no YARA source compiled")
    rules = comp.build()
    buf = io.BytesIO()
    rules.serialize_into(buf)
    data = buf.getvalue()
    chunks = [data[i:i + CHUNK] for i in range(0, len(data), CHUNK)]
    for seq, piece in enumerate(chunks):
        ch.artifact(Artifact(MODULE, "yarc_chunk", "/", None, {"seq": seq, "b64": base64.b64encode(piece).decode()}))
    ch.artifact(Artifact(MODULE, "yara_built", "/", None, {
        "files_ok": ok, "files_failed": failed, "rules": sum(1 for _ in rules), "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(), "chunks": len(chunks)}))


def main(inp: BinaryIO, out: BinaryIO, params: Any = None) -> int:
    from analizator.worker.bootstrap import TMP_ENV

    ch = Channel(inp, out)
    ch.hello("analizator.worker.tasks.yara_compile", __version__)
    try:
        if params not in (None, {}):
            raise ValueError("no parameters expected")
        run(ch, os.environ[TMP_ENV])
    except Exception as exc:  # noqa: BLE001 - reported to the parent, which decides
        ch.error(f"yara compile failed: {type(exc).__name__}: {exc}"[:1000])
        ch.done()
        return 1
    ch.done()
    return 0
