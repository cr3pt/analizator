# FILE: src/analizator/commands_memory_link.py
"""CLI `memory correlate DUMP IMAGE` (T-059f): a memory dump and a disk image of the same system in one
case. Links them, reads executable identifiers from the disk in the worker (detector binids) and stores
the matches: images backed / not backed by a file, URLs also in browser history, shell commands that
no history file holds. Disk artifacts (browser_visit, shell_command) come from an earlier `scan`."""
import argparse
import json
import os
from typing import Any

from analizator import __version__
from analizator.commands import EXIT_OK, _case
from analizator.commands_fs import _evidence_sha, _sandbox, _warn, opened
from analizator.contracts.types import Artifact
from analizator.memory import correlate
from analizator.unlock import audit_details


def _rows(case: Any, kind: str, source: str | None = None) -> list[dict[str, Any]]:
    return [r for r in case.db.artifacts(kind) if source is None or r["source_path"] == source]


def _disk_ids(a: argparse.Namespace, case: Any, dump: str) -> tuple[list[dict[str, Any]], list[str], dict[str, Any]]:
    found: list[dict[str, Any]] = []
    with opened(a) as (_, fs, part):
        link = {"dump": dump, "dump_sha256": _evidence_sha(case, dump), "image": os.path.abspath(a.image),
                "image_sha256": _evidence_sha(case, a.image), "partition": part.index, "volume": a.volume}
        case.audit.append(case.examiner, "memory_correlate_start", dump, sha256=link["dump_sha256"], details={
            **link, "tool_version": __version__, "sandbox": _sandbox(a), **audit_details(a)})
        errors = fs.scan(["binids"], lambda art: found.append(
            {"source_path": art.source_path, "timestamp_ns": None, "data": dict(art.data)}))
    return found, errors, link


def cmd_memory_correlate(a: argparse.Namespace) -> int:
    if not a.case:
        raise ValueError("--case is required for memory correlate")
    dump = os.path.abspath(a.dump)
    case = _case(a)
    assert case is not None
    counts: dict[str, int] = {}
    try:
        if not _rows(case, "memory_dump", dump):
            raise ValueError(f"no memory scan of {dump} in this case: run `analizator memory scan` first")
        disk, errors, link = _disk_ids(a, case, dump)
        arts = [Artifact("memory", "memory_link", dump, None, {"severity": "info", **link,
                                                               "disk_executables": len(disk)})]
        arts += correlate.images(dump, _rows(case, "memory_image", dump), disk)
        arts += correlate.urls(dump, _rows(case, "memory_url", dump), _rows(case, "browser_visit"))
        arts += correlate.history(dump, _rows(case, "memory_shell_history", dump), _rows(case, "shell_command"))
        for art in arts:
            case.db.add_artifact(art)
            counts[art.kind] = counts.get(art.kind, 0) + 1
        case.audit.append(case.examiner, "memory_correlate_done", dump, sha256=link["dump_sha256"],
                          details={"counts": counts, "errors": len(errors)})
    except Exception as exc:
        case.audit.append(case.examiner, "memory_correlate_failed", dump, details={"error": str(exc)[:300]})
        raise
    finally:
        case.close()
    if a.json:
        print(json.dumps({"link": link, "counts": counts, "errors": errors[:100]}, indent=2, ensure_ascii=False))
    else:
        for k, n in sorted(counts.items()):
            print(f"{k}\t{n}")
        if not _has_disk_scan(counts):
            print("note: URL/history comparison needs `analizator scan IMAGE --case` first")
    _warn(errors)
    return EXIT_OK


def _has_disk_scan(counts: dict[str, int]) -> bool:
    return any(k in counts for k in ("memory_url_in_history", "memory_history_not_on_disk"))


def add_parser(ms: Any, case: argparse.ArgumentParser, fsp: argparse.ArgumentParser) -> None:
    co = ms.add_parser("correlate", parents=[case, fsp],
                       help="link a memory dump with a disk image of the same system and match their artifacts")
    co.add_argument("dump")
    co.add_argument("image")
    co.add_argument("--json", action="store_true")
    co.set_defaults(func=cmd_memory_correlate)
