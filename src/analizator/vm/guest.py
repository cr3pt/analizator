"""Trusted Linux guest broker. Analysis runs in the existing worker sandbox."""
import hashlib
import json
import os
import sys
import tty
from pathlib import Path

from analizator.vm import protocol as p
from analizator.vm import text_preview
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


def _merge_members(ledger: dict[str, dict], rows: object, engine: str) -> dict[str, dict]:
    """Accept an entire engine ledger or none; identities refer to member ordinals, not paths."""
    if type(rows) is not list or len(rows) > p.MAX_MEMBERS:
        raise ValueError("invalid engine inventory")
    updated = {}
    for row in rows:
        if (type(row) is not dict or set(row) != p.MEMBER_FIELDS | {"status"}
                or not p.member_metadata(row) or row["status"] not in p.MEMBER_STATES
                or (engine != "static" and row["status"] in p.MEMBER_STATIC_ONLY)
                or (row["sha256"] is not None) != (row["status"] in p.MEMBER_READ)
                or row["id"] in updated):
            raise ValueError("invalid engine archive member")
        ident = row["id"]
        parent, sep, _ = ident.rpartition(".")
        if sep and parent not in updated:
            raise ValueError("missing parent in engine inventory")
        old = ledger.get(ident)
        if old is not None and (old["name"] != row["name"] or any(
                old[key] is not None and row[key] is not None and old[key] != row[key] for key in ("size", "sha256"))):
            raise ValueError("engine archive member disagrees with earlier analysis")
        updates = {key: row[key] if row[key] is not None or old is None else old[key] for key in p.MEMBER_FIELDS}
        updated[ident] = {**updates, "engines": {**(old["engines"] if old else {}), engine: row["status"]}}
    return {**ledger, **updated}


def scan(sample: bytes, *, documents: bool = False) -> dict:
    from analizator.commands_fs import _clamav, _yara
    from analizator.plugins.standard.clamav_scan import read_dirs
    from analizator.plugins.standard.yara_scan import RULES_FILE

    rows = []
    ledger: dict[str, dict] = {}
    result = {"sha256": hashlib.sha256(sample).hexdigest(), "size": len(sample),
              "format": "other", "engines": {}, "inventory_version": p.INVENTORY_VERSION}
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
                p.validate_engine(row.get("result"))
                fmt = row.get("format")
                if fmt not in p.FORMATS or (result["format"] != "other" and result["format"] != fmt):
                    raise ValueError("engine format disagrees with earlier analysis")
                ledger = _merge_members(ledger, row.get("members", []), engine)
                result["format"] = fmt
                result["engines"][engine] = row["result"]
                if row["result"]["status"] != "complete":
                    diagnostic(engine, "worker returned partial coverage")
                continue
            diagnostic(engine, _worker_detail(worker))
        except (OSError, RuntimeError, ValueError) as exc:
            diagnostic(engine, f"worker startup: {type(exc).__name__}: {exc}")
        result["engines"][engine] = {"status": status, "checked": 0, "findings": []}
    if ledger or result["format"] not in ("pdf", "pe", "elf", "other"):
        order = sorted(ledger, key=lambda ident: tuple(int(part) for part in ident.split(".")))
        if len(order) > p.MAX_MEMBERS:
            result["members_truncated"] = True
            for engine in result["engines"].values():
                if engine["status"] == "complete":
                    engine["status"] = "partial"
        result["members"] = [ledger[key] for key in order[:p.MAX_MEMBERS]]
        for row in result["members"]:
            for name in p.ENGINES:
                status = result["engines"][name]["status"]
                state = row["engines"].setdefault(name, status if status in ("failed", "unavailable") else "not_listed")
                if status == "complete" and state != "complete":
                    result["engines"][name]["status"] = "partial"
    return result


def preview(sample: bytes, request: dict) -> dict:
    rows = []
    worker = run_worker(
        TASK, Limits(memory_bytes=1 << 30, cpu_seconds=35, wall_seconds=50, max_artifacts=1, max_file_bytes=0),
        EvidenceReadHandler(len(sample), lambda offset, length: sample[offset:offset + length]),
        params={"size": len(sample), "engine": "static", "clamav": None, "documents": False, "preview": request},
        on_artifact=rows.append, sandbox=True)
    if worker.status != "ok" or len(rows) != 1 or rows[0].module != TASK or rows[0].kind != "text":
        return {"request": request, "status": "unavailable", "text": "", "encoding": None,
                "line": 1, "next": None, "limited": False}
    return rows[0].data


def respond(tag: bytes, sample: bytes) -> bytes:
    if tag == p.CUSTOM_TAG:
        from analizator.plugins.custom import loads

        size = int.from_bytes(sample[:4], "big")
        if not 1 <= size <= p.CUSTOM_MANIFEST_CAP or not 1 <= len(sample) - 4 - size <= p.MAX_SAMPLE:
            raise ValueError("invalid Custom VM request")
        spec = loads(sample[4:4 + size])
        # Search raw evidence only; never execute plugin code, parse file formats or emit a match offset.
        return b"1" if any(sample.find(needle, 4 + size) >= 0 for needle in spec.needles) else b"0"
    if tag == b"TEXT":
        request, sample = text_preview.split(sample)
        raw = json.dumps(preview(sample, request), ensure_ascii=True, separators=(",", ":")).encode("ascii")
        text_preview.decode(raw, request)
    else:
        if len(sample) > p.MAX_SAMPLE:
            raise ValueError("VM sample exceeds limit")
        raw = json.dumps(scan(sample, documents=tag == b"ADOC"), ensure_ascii=True,
                         separators=(",", ":")).encode("ascii")
        p.decode_report(raw, sample, require_inventory=True)
    return raw


def main() -> int:
    if sys.platform != "linux" or os.geteuid() == 0 or len(sys.argv) != 2 or sys.argv[1] != "/dev/hvc0":
        return 2
    with open(sys.argv[1], "r+b", buffering=0) as port:
        tty.setraw(port.fileno())
        # Ready byte prevents the host sending evidence before the port is raw.
        port.write(b"AVM1")
        tag, sample = p.read_tagged_frame(port, (*p.SAMPLE_TAGS, b"TEXT", p.CUSTOM_TAG),
                                          p.CUSTOM_FRAME_CAP, other_cap=p.MAX_SAMPLE + text_preview.META + 2)
        reply = respond(tag, sample)
        for part in (p.header(p.CUSTOM_REPLY if tag == p.CUSTOM_TAG else b"RSLT", len(reply)), reply):
            view = memoryview(part)
            while view:
                written = port.write(view)
                if not written:
                    raise OSError("VM serial write stopped")
                view = view[written:]
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
