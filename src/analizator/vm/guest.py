"""Trusted Linux guest broker. Analysis runs in the existing worker sandbox."""
import hashlib
import json
import os
import sys
import tty
from pathlib import Path

from analizator.vm import protocol as p
from analizator.worker.evidence import EvidenceReadHandler
from analizator.worker.limits import Limits
from analizator.worker.supervisor import WorkerResult, run_worker

TASK = "analizator.worker.tasks.vm_sample"


def _worker_detail(worker: WorkerResult) -> str:
    lines = worker.stderr_tail.splitlines()
    # Report the underlying library error before the generic guest adapter exception.
    relevant = [line.strip() for line in lines if line.lstrip().startswith(
        ("LibClamAV", "LibClamAV Error", "sandbox error:", "analizator.detect.clamav_lib.ClamAVUnavailable:",
         "OSError:", "PermissionError:", "MemoryError", "RuntimeError:"))]
    return " | ".join(filter(None, (worker.status, worker.detail, *relevant[:3], *worker.errors[:1])))


def scan(sample: bytes, *, documents: bool = False) -> dict:
    from analizator.commands_fs import _clamav, _yara
    from analizator.detect.clamav_scan import read_dirs
    from analizator.detect.yara_scan import RULES_FILE

    rows = []
    result = {"sha256": hashlib.sha256(sample).hexdigest(), "size": len(sample),
              "format": "other", "engines": {}}
    smoke = sample == p.SMOKE_PDF

    def diagnostic(engine: str, message: str) -> None:
        if smoke:
            clean = " ".join("".join(c if c.isprintable() else " " for c in message).split())
            result.setdefault("startup_diagnostics", {})[engine] = clean[:p.MAX_DIAGNOSTIC] or "no detail"

    for engine in p.ENGINES:
        try:
            packaged = os.environ.get("ANALIZATOR_VM_PACKAGED") == "1"
            yara = None
            if engine == "yara":
                if packaged:
                    rules = Path("/opt/analizator-vm-rules/core.yarac")
                    if not 0 < rules.stat().st_size <= 64 << 20:
                        raise ValueError("invalid guest YARA rule pack")
                    yara = (rules.read_bytes(),)
                else:
                    yara = _yara("installed")
            clam = _clamav("system" if packaged else "installed", 128) if engine == "clamav" else None
        except (ImportError, OSError, RuntimeError, ValueError) as exc:
            diagnostic(engine, f"engine configuration: {type(exc).__name__}: {exc}")
            yara = clam = None
        if (engine == "yara" and not yara) or (engine == "clamav" and not clam):
            result["engines"][engine] = {"status": "unavailable", "checked": 0, "findings": []}
            continue
        cfg = clam[0] if clam else None
        rows.clear()
        status = "failed"
        try:
            worker = run_worker(
                TASK, Limits(memory_bytes=(6 << 30) if cfg else (1 << 30), cpu_seconds=60,
                             wall_seconds=80, max_artifacts=1, max_file_bytes=(512 << 20) if cfg else 0),
                EvidenceReadHandler(len(sample), lambda offset, length: sample[offset:offset + length]),
                params={"size": len(sample), "engine": engine, "clamav": cfg, "documents": documents}, on_artifact=rows.append,
                files={RULES_FILE: yara[0]} if yara else None,
                read_dirs=read_dirs(cfg) if cfg else (), sandbox=True)
            if worker.status == "ok" and len(rows) == 1 and rows[0].module == TASK and rows[0].kind == engine:
                row = rows[0].data
                if engine == "static":
                    result["format"] = row["format"]
                result["engines"][engine] = row["result"]
                if row["result"]["status"] != "complete":
                    diagnostic(engine, "worker returned partial coverage")
                continue
            diagnostic(engine, _worker_detail(worker))
        except (OSError, RuntimeError, ValueError) as exc:
            diagnostic(engine, f"worker startup: {type(exc).__name__}: {exc}")
        result["engines"][engine] = {"status": status, "checked": 0, "findings": []}
    return result


def main() -> int:
    if sys.platform != "linux" or os.geteuid() == 0 or len(sys.argv) != 2 or sys.argv[1] != "/dev/hvc0":
        return 2
    with open(sys.argv[1], "r+b", buffering=0) as port:
        tty.setraw(port.fileno())
        # Ready byte prevents the host sending evidence before the port is raw.
        port.write(b"AVM1")
        tag, sample = p.read_tagged_frame(port, p.SAMPLE_TAGS, p.MAX_SAMPLE)
        reply = json.dumps(scan(sample, documents=tag == b"ADOC"), ensure_ascii=True, separators=(",", ":")).encode("ascii")
        p.decode_report(reply, sample)
        for part in (p.header(b"RSLT", len(reply)), reply):
            view = memoryview(part)
            while view:
                written = port.write(view)
                if not written:
                    raise OSError("VM serial write stopped")
                view = view[written:]
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
