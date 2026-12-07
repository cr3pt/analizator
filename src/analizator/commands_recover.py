# FILE: src/analizator/commands_recover.py
"""CLI `recover` (T-033a): export deleted files into <case>/recovered/<UTC time>/ via the worker."""
import argparse
import hashlib
import json
import time
from pathlib import Path
from typing import Any

from analizator import __version__
from analizator.commands import EXIT_OK, _case
from analizator.commands_fs import _evidence_sha, _sandbox, _warn, opened
from analizator.contracts.types import Artifact
from analizator.recover import RecoveryWriter

MODULE = "fs.recover"


def _artifact(rec: dict[str, Any], out_rel: str) -> Artifact:
    ts = rec.get("mtime_ns") or rec.get("ctime_ns")
    sev = "info" if rec["error"] is None else "low"
    data = {k: rec[k] for k in ("inode", "size", "md5", "sha1", "sha256", "error", "mtime_ns", "ctime_ns",
                                "btime_ns")}
    return Artifact(MODULE, "recovered_file", rec["path"], ts,
                    {"severity": sev, **data, "exported_to": f"{out_rel}/{rec['file']}" if rec["file"] else None})


def _manifest(out_dir: str, a: argparse.Namespace, records: list[dict[str, Any]]) -> str:
    body = json.dumps({"image": a.image, "partition": a.partition, "tool_version": __version__,
                       "files": records}, indent=2, ensure_ascii=False).encode()
    path = Path(out_dir) / "manifest.json"
    with open(path, "xb") as fh:
        fh.write(body)
    path.chmod(0o400)
    return hashlib.sha256(body).hexdigest()


def cmd_recover(a: argparse.Namespace) -> int:
    if not a.case:
        raise ValueError("--case is required for recover")
    case = _case(a)
    assert case is not None
    out_rel = "recovered/" + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    out_dir = str(Path(a.case) / out_rel)
    try:
        with opened(a) as (_, fs, part):
            case.audit.append(case.examiner, "recover_start", a.image, sha256=_evidence_sha(case, a.image),
                              details={"partition": part.index, "path": a.path, "max_size": a.max_size,
                                       "max_total": a.max_total, "out": out_rel, "tool_version": __version__,
                                       "sandbox": _sandbox(a)})
            Path(out_dir).parent.mkdir(exist_ok=True)
            writer = RecoveryWriter(out_dir, a.max_size, a.max_total)

            def sink(art: Artifact) -> None:
                rec = writer.feed(art)
                if rec is not None:
                    case.db.add_artifact(_artifact(rec, out_rel))

            try:
                errors = fs.recover(a.max_size, sink, a.path)
            finally:
                writer.close()
        msha = _manifest(out_dir, a, writer.records)
        case.audit.append(case.examiner, "recover_done", f"{out_rel}/manifest.json", sha256=msha,
                          details={"files": sum(1 for r in writer.records if r["file"]), "bytes": writer.total,
                                   "skipped": sum(1 for r in writer.records if not r["file"]),
                                   "errors": len(dict.fromkeys(errors))})
    except Exception as exc:
        case.audit.append(case.examiner, "recover_failed", a.image, details={"error": str(exc)[:300]})
        raise
    finally:
        case.close()
    _print(a, out_rel, writer.records, errors)
    return EXIT_OK


def _print(a: argparse.Namespace, out_rel: str, records: list[dict[str, Any]], errors: list[str]) -> None:
    if a.json:
        print(json.dumps({"out": out_rel, "files": records, "errors": len(dict.fromkeys(errors))},
                         indent=2, ensure_ascii=False))
    else:
        for r in records:
            status = r["error"] or "ok"
            print(f"{r['file'] or '-'}\t{r['size']}\t{r['sha256'] if r['file'] else '-'}\t{r['path']}\t{status}")
        print(f"recovered={sum(1 for r in records if r['file'])} out={out_rel}")
    _warn(errors)


def add_parser(sub: Any, parents: list[argparse.ArgumentParser]) -> None:
    rc = sub.add_parser("recover", parents=parents,
                        help="export deleted files (FAT/NTFS/ext/HFS+ via pytsk3) into the case directory")
    rc.add_argument("image")
    rc.add_argument("--path", default="/", help="only under this directory (default /)")
    rc.add_argument("--max-size", type=int, default=256 << 20, help="per-file limit in bytes (default 256 MiB)")
    rc.add_argument("--max-total", type=int, default=8 << 30, help="total output limit in bytes (default 8 GiB)")
    rc.add_argument("--json", action="store_true")
    rc.set_defaults(func=cmd_recover)
