# FILE: src/analizator/commands_export.py
"""CLI `export` (T-064a: allocated files out of the evidence, like FTK Imager "Export Files") and
`hashlist` (T-064b: CSV of MD5/SHA-1/SHA-256, like "Export File Hash List").

Export goes through the same validated worker stream as `recover`: files land in
<case>/exported/<UTC time>/ as <seq>.bin (default) or, with --keep-names, under files/ with cleaned
evidence names (export_names.py); always mode 0400, never overwriting, plus manifest.json.
"""
import argparse
import csv
import hashlib
import os
import sys
import time
from typing import Any

from analizator import __version__
from analizator.commands import EXIT_OK, EXIT_PARTIAL, _case
from analizator.commands_fs import (
    _evidence_sha,
    _sandbox,
    opened,
    printable,
    recorded_warnings,
)
from analizator.commands_recover import export
from analizator.contracts.types import Artifact, Partition
from analizator.export_names import KeepNames
from analizator.private_output import private_opener
from analizator.recover import TIME_KEYS, RecoveryWriter, seq_name
from analizator.timeline import safe_cell
from analizator.unlock import audit_details

CSV_HEADER = ("md5", "sha1", "sha256", "size", "mtime_utc", "path")


def _exported(rec: dict[str, Any], out_rel: str, part: Partition) -> Artifact:
    sev = "info" if rec["error"] is None else "low"
    data = {k: rec[k] for k in ("inode", "size", "md5", "sha1", "sha256", "error", *TIME_KEYS)}
    if "stream_name" in rec:
        data.update(stream_name=rec["stream_name"], stream_size=rec["stream_size"], source_file=rec["source_file"])
    if "xattr_name" in rec:
        data.update(xattr_name=rec["xattr_name"], xattr_size=rec["xattr_size"])
    if "source_entry" in rec:
        data.update(source_entry=rec["source_entry"], read_status=rec["read_status"])
    return Artifact("fs.export", "exported_file", rec["path"], rec.get("mtime_ns"),
                    {"severity": sev, **data, "exported_to": f"{out_rel}/{rec['file']}" if rec["file"] else None})


def cmd_export(a: argparse.Namespace) -> int:
    def writer(out_dir: str) -> RecoveryWriter:
        return RecoveryWriter(out_dir, a.max_size, a.max_total, KeepNames() if a.keep_names else seq_name,
                              keep_empty=True)

    return export(a, "export", {"path": a.path, "recursive": a.recursive, "keep_names": a.keep_names,
                                "include_ads": a.include_ads, "include_xattrs": a.include_xattrs},
                  lambda fs, sink: fs.export(a.path, a.recursive, a.max_size, sink, include_ads=a.include_ads,
                                              include_xattrs=a.include_xattrs),
                  _exported, writer)


def _utc(ns: Any) -> str:
    if type(ns) is not int:
        return ""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ns // 1_000_000_000))


def _row(art: Artifact) -> tuple[str, ...]:
    d = art.data
    return (str(d.get("md5", "")), str(d.get("sha1", "")), str(d.get("sha256", "")), str(d.get("size", "")),
            _utc(art.timestamp_ns), art.source_path)


def write_csv(out: str, rows: list[tuple[str, ...]]) -> str:
    """New file only (xb), 0400; returns its SHA-256. Evidence paths start with '/', but every cell
    comes from the worker, so a formula-like cell is still quoted (timeline.safe_cell)."""
    digest = hashlib.sha256()
    with open(out, "xb", opener=private_opener) as fh:
        class HashingText:
            def write(self, text: str) -> int:
                chunk = text.encode("utf-8")
                fh.write(chunk)
                digest.update(chunk)
                return len(text)

        w = csv.writer(HashingText(), lineterminator="\r\n")
        w.writerow(CSV_HEADER)
        w.writerows([safe_cell(c) for c in row] for row in rows)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(out, 0o400)
    return digest.hexdigest()


def cmd_hashlist(a: argparse.Namespace) -> int:
    if os.path.lexists(a.out):
        raise FileExistsError(f"{a.out} exists; the hash list is never overwritten")
    case = _case(a)
    rows: list[tuple[str, ...]] = []
    try:
        with opened(a) as (_, fs, part):
            if case is not None:
                case.audit.append(case.examiner, "hashlist_start", a.image, sha256=_evidence_sha(case, a.image),
                                  details={"partition": part.index, "path": a.path, "out": a.out,
                                           "max_file_size": a.max_size, "tool_version": __version__, "sandbox": _sandbox(a),
                                           **audit_details(a)})
            errors = fs.digests(a.max_size, lambda art: rows.append(_row(art)), a.path)
        rows.sort(key=lambda r: r[-1])
        sha = write_csv(a.out, rows)
        warnings = recorded_warnings(errors)
        status = "partial" if warnings else "complete"
        if case is not None:
            case.audit.append(case.examiner, "hashlist_done", a.out, sha256=sha,
                              details={"files": len(rows), "errors": len(warnings), "status": status,
                                       "warning_details": warnings})
    except Exception as exc:
        if case is not None:
            case.audit.append(case.examiner, "hashlist_failed", a.image, details={"error": str(exc)[:300]})
        raise
    finally:
        if case is not None:
            case.close()
    print(f"files={len(rows)} errors={len(warnings)} status={status} out={printable(a.out)} sha256={sha}")
    for warning in warnings:
        print(f"warning: {printable(warning)}", file=sys.stderr)
    return EXIT_PARTIAL if warnings else EXIT_OK


def add_parser(sub: Any, parents: list[argparse.ArgumentParser]) -> None:
    ex = sub.add_parser("export", parents=parents,
                        help="copy allocated files out of the evidence into the case directory (0400, manifest)")
    ex.add_argument("image")
    ex.add_argument("--path", default="/", help="file or directory to export (default /)")
    ex.add_argument("-r", "--recursive", action="store_true", help="whole subtree, not only direct children")
    ex.add_argument("--keep-names", action="store_true",
                    help="recreate the tree under files/ with cleaned names (default: <seq>.bin + manifest)")
    ex.add_argument("--include-ads", action="store_true", help="include NTFS alternate data streams")
    ex.add_argument("--include-xattrs", action="store_true", help="copy extended attributes from ext2/3/4, APFS or HFS+")
    ex.add_argument("--max-size", type=int, default=4 << 30, help="per-file limit in bytes (default 4 GiB)")
    ex.add_argument("--max-total", type=int, default=64 << 30, help="total output limit (default 64 GiB)")
    ex.add_argument("--json", action="store_true")
    ex.set_defaults(func=cmd_export)
    hl = sub.add_parser("hashlist", parents=parents, help="CSV of MD5/SHA-1/SHA-256 of allocated files")
    hl.add_argument("image")
    hl.add_argument("--out", required=True, help="new CSV file (never overwritten)")
    hl.add_argument("--path", default="/", help="only under this directory (default /)")
    hl.add_argument("--max-size", type=int, help="optional deliberate exclusion of larger files, in bytes (default: none)")
    hl.set_defaults(func=cmd_hashlist)
