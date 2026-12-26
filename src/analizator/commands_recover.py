# FILE: src/analizator/commands_recover.py
"""CLI `recover` (T-033a) and `carve` (T-033b): export files into <case>/<kind>/<UTC time>/ via the worker."""
import argparse
import hashlib
import json
import os
import re
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from analizator import __version__
from analizator.carve import header_regex
from analizator.cli_output import print_row
from analizator.commands import EXIT_OK, _case
from analizator.commands_fs import _evidence_sha, _sandbox, _warn, opened, printable
from analizator.contracts.types import Artifact, Partition
from analizator.private_output import private_opener
from analizator.recover import RecoveryWriter, link_export_sources
from analizator.unlock import audit_details

_CARVED = re.compile(r"^carved/([a-z]+)@(\d+)$")
_CARVED_TEXT = re.compile(r"carved/text-(utf8|utf16le)@(\d{1,20})-(\d{1,20})")
_TIMES = ("mtime_ns", "ctime_ns", "btime_ns")


def _recovered(rec: dict[str, Any], out_rel: str, part: Partition) -> Artifact:
    sev = "info" if rec["error"] is None else "low"
    data = {k: rec[k] for k in ("inode", "size", "md5", "sha1", "sha256", "error", *_TIMES)}
    return Artifact("fs.recover", "recovered_file", rec["path"], rec.get("mtime_ns") or rec.get("ctime_ns"),
                    {"severity": sev, **data, "exported_to": f"{out_rel}/{rec['file']}" if rec["file"] else None})


def _carved(rec: dict[str, Any], out_rel: str, part: Partition) -> Artifact:
    if m_text := _CARVED_TEXT.fullmatch(rec["path"]):
        start, hit = int(m_text[2]), int(m_text[3])
        if not (0 <= start <= hit < part.length and start + rec["size"] <= part.length):
            raise ValueError("invalid text carve coordinates")
        coords = {"encoding": {"utf8": "UTF-8", "utf16le": "UTF-16LE"}[m_text[1]],
                  "partition_offset": start, "image_offset": part.offset + start,
                  "hit_partition_offset": hit, "hit_image_offset": part.offset + hit}
        rec.update(coords)
        return Artifact("fs.carve", "carved_text", rec["path"], None,
                        {"severity": "info", "exported_to": f"{out_rel}/{rec['file']}" if rec["file"] else None,
                         "size": rec["size"], "sha256": rec["sha256"], "error": rec["error"], **coords})
    m = _CARVED.match(rec["path"])
    if m is None:
        raise ValueError(f"unexpected carve record {rec['path'][:80]!r}")
    off = int(m[2])
    data = {k: rec[k] for k in ("size", "md5", "sha1", "sha256", "error")}
    return Artifact("fs.carve", "carved_file", rec["path"], None,
                    {"severity": "info", "type": m[1], "partition_offset": off, "image_offset": part.offset + off,
                     **data, "exported_to": f"{out_rel}/{rec['file']}" if rec["file"] else None})


def _manifest(out_dir: str, a: argparse.Namespace, records: list[dict[str, Any]],
              source_view: dict[str, Any] | None = None) -> str:
    manifest = {"image": a.image, "partition": a.partition, "tool_version": __version__, "files": records}
    if source_view is not None:
        manifest["source_view"] = source_view
    body = json.dumps(manifest, indent=2, ensure_ascii=False).encode()
    path = Path(out_dir) / "manifest.json"
    with open(path, "xb", opener=private_opener) as fh:
        fh.write(body)
    path.chmod(0o400)
    return hashlib.sha256(body).hexdigest()


def _free_dir(case_dir: str, rel: str) -> str:
    """Never reuse an output directory (two runs in the same second get -2, -3, ...)."""
    cand, n = rel, 1
    while (Path(case_dir) / cand).exists():
        n += 1
        cand = f"{rel}-{n}"
    return cand


OUT_DIRS = {"recover": "recovered/", "carve": "carved/", "export": "exported/"}


def export(a: argparse.Namespace, action: str, details: dict[str, Any], call: Callable[[Any, Any], list[str]],
           to_artifact: Callable[[dict[str, Any], str, Partition], Artifact],
           make_writer: Callable[[str], RecoveryWriter] | None = None) -> int:
    if not a.case:
        raise ValueError(f"--case is required for {action}")
    case = _case(a)
    assert case is not None
    out_rel = _free_dir(a.case, OUT_DIRS[action] + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()))
    out_dir = str(Path(a.case) / out_rel)
    source_view = None
    try:
        with opened(a) as (_, fs, part):
            if action == "export" or details.get("mode") == "text":
                source_view = {"image_path": os.path.abspath(a.image), "partition_index": part.index,
                               "partition_offset": part.offset, "partition_length": part.length,
                               "volume_index": getattr(a, "volume", 0) or 0,
                               "snapshot": getattr(a, "snapshot", None), "shadow": getattr(a, "shadow", None)}
            case.audit.append(case.examiner, f"{action}_start", a.image, sha256=_evidence_sha(case, a.image),
                              details={"partition": part.index, **details, "max_size": a.max_size,
                                       "max_total": a.max_total, "out": out_rel, "tool_version": __version__,
                                       "sandbox": _sandbox(a), **audit_details(a)})
            Path(out_dir).parent.mkdir(mode=0o700, exist_ok=True)
            writer = (make_writer or (lambda d: RecoveryWriter(d, a.max_size, a.max_total)))(out_dir)

            def sink(art: Artifact) -> None:
                rec = writer.feed(art)
                if rec is not None:
                    case.db.add_artifact(to_artifact(rec, out_rel, part))

            try:
                errors = call(fs, sink)
            finally:
                writer.close()
        if action == "export":
            link_export_sources(writer.records)
        msha = _manifest(out_dir, a, writer.records, source_view)
        case.audit.append(case.examiner, f"{action}_done", f"{out_rel}/manifest.json", sha256=msha,
                          details={"files": sum(1 for r in writer.records if r["file"]), "bytes": writer.total,
                                   "skipped": sum(1 for r in writer.records if not r["file"]),
                                   "errors": len(dict.fromkeys(errors))})
    except Exception as exc:
        case.audit.append(case.examiner, f"{action}_failed", a.image, details={"error": str(exc)[:300]})
        raise
    finally:
        case.close()
    _print(a, out_rel, writer.records, errors)
    return EXIT_OK


def cmd_recover(a: argparse.Namespace) -> int:
    return export(a, "recover", {"path": a.path}, lambda fs, sink: fs.recover(a.max_size, sink, a.path), _recovered)


def cmd_carve(a: argparse.Namespace) -> int:
    if getattr(a, "text", None) is not None:
        from analizator.carve_text import MAX_HITS, validate

        query = validate(a.text)
        if a.all or getattr(a, "snapshot", None) is not None or getattr(a, "shadow", None) is not None:
            raise ValueError("--text only searches unallocated space in the current NTFS volume")
        if not 1 <= a.max_hits <= MAX_HITS:
            raise ValueError(f"--max-hits must be 1..{MAX_HITS}")
        return export(a, "carve", {"mode": "text", "scope": "unallocated", "max_hits": a.max_hits},
                      lambda fs, sink: fs.carve([], "unallocated", sink, text=query, max_hits=a.max_hits),
                      _carved, lambda d: RecoveryWriter(d, a.max_size, a.max_total,
                                                        namer=lambda seq, _path: f"{seq:06d}.txt"))
    types = a.types.split(",")
    header_regex(types)  # fail fast, before the audit entry
    scope = "all" if a.all else "unallocated"
    return export(a, "carve", {"types": types, "scope": scope},
                  lambda fs, sink: fs.carve(types, scope, sink), _carved)


def _print(a: argparse.Namespace, out_rel: str, records: list[dict[str, Any]], errors: list[str]) -> None:
    if a.json:
        print(json.dumps({"out": out_rel, "files": records, "errors": len(dict.fromkeys(errors))},
                         indent=2, ensure_ascii=False))
    else:
        for r in records:
            status = r["error"] or "ok"
            print_row(r["file"] or "-", r["size"], r["sha256"] if r["file"] else "-", r["path"], status)
        print(f"exported={sum(1 for r in records if r['file'])} out={printable(out_rel)}")
    _warn(errors)


def add_parser(sub: Any, parents: list[argparse.ArgumentParser]) -> None:
    rc = sub.add_parser("recover", parents=parents,
                        help="export deleted files (FAT/NTFS/ext/HFS+ via pytsk3) into the case directory")
    rc.add_argument("image")
    rc.add_argument("--path", default="/", help="only under this directory (default /)")
    cv = sub.add_parser("carve", parents=parents, help="carve files or find literal text in unallocated space")
    cv.add_argument("image")
    choices = cv.add_mutually_exclusive_group()
    choices.add_argument("--types", default="jpeg,png,gif,pdf,zip", help="comma-separated (default: all)")
    choices.add_argument("--text", help="literal fragment in unallocated NTFS space (UTF-8 and UTF-16LE)")
    cv.add_argument("--max-hits", type=int, default=1000, help="text only: maximum hits (1..1000)")
    cv.add_argument("--all", action="store_true", help="carve the whole partition, not only unallocated space")
    for p, func in ((rc, cmd_recover), (cv, cmd_carve)):
        p.add_argument("--max-size", type=int, default=256 << 20, help="per-file limit in bytes (default 256 MiB)")
        p.add_argument("--max-total", type=int, default=8 << 30, help="total output limit (default 8 GiB)")
        p.add_argument("--json", action="store_true")
        p.set_defaults(func=func)
