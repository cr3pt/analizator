# FILE: src/analizator/commands_report.py
"""`analizator report`: HTML report of a case directory (T-019). Reads the case, writes one file."""
import argparse
import hashlib
import json
import os
import time
from contextlib import suppress
from pathlib import Path
from typing import Any

from analizator import report, report_json, report_pdf
from analizator.audit import recover_pending_head, verify
from analizator.casedb import CaseDB
from analizator.cli_output import printable
from analizator.commands import EXIT_INTEGRITY, EXIT_OK, _case
from analizator.commands_fs import _check_tz
from analizator.detect import sigma
from analizator.private_output import private_opener


def read_audit(path: str) -> list[dict[str, Any]]:
    """Events that parse; integrity is judged separately by verify()."""
    out: list[dict[str, Any]] = []
    if not os.path.exists(path):
        return out
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            try:
                ev = json.loads(line)["event"]
            except (ValueError, KeyError, TypeError):
                continue
            if isinstance(ev, dict):
                out.append(ev)
    return out


def _open(a: argparse.Namespace, what: str, *, recover_head: bool = False,
          readonly_on_broken: bool = False) -> tuple[Any, CaseDB, Any, str]:
    if not a.case:
        raise ValueError(f"--case is required for {what}")
    if not (Path(a.case) / "case.db").is_file():
        raise ValueError(f"no case database in {a.case}")
    audit_path = str(Path(a.case) / "audit.jsonl")
    res = verify(audit_path)
    if recover_head and res.error == "sidecar head mismatch":
        with suppress(ValueError):  # Invalid transitions leave the normal integrity failure in place.
            recover_pending_head(audit_path)
            res = verify(audit_path)
    # A broken audit log is never appended to: the output is still written, without an entry.
    case = _case(a) if res.ok else None
    db = case.db if case else CaseDB(str(Path(a.case) / "case.db"), readonly=readonly_on_broken)
    return case, db, res, audit_path


def _write(a: argparse.Namespace, data: bytes) -> None:
    with open(a.out, "wb" if a.force else "xb", opener=private_opener) as fh:
        fh.write(data)


def cmd_report(a: argparse.Namespace) -> int:
    _check_tz(a.tz)
    case, db, res, audit_path = _open(a, "report")
    try:
        kw = dict(case_name=Path(a.case).name, examiner=case.examiner if case else (a.examiner or "-"),
                  generated_ns=time.time_ns(), evidence=db.list_evidence(), artifacts=db.artifacts(),
                  notes=db.all_notes(), bookmarks=db.list_bookmarks(), tags=db.all_tags(),
                  audit=read_audit(audit_path), verify=res, tz=a.tz, max_rows=a.max_rows,
                  llm=db.llm_answers() if a.include_llm else None)
        fmt = a.format or {".pdf": "pdf", ".json": "json"}.get(Path(a.out).suffix.lower(), "html")
        if fmt == "pdf":
            data = report_pdf.build_pdf(**kw)
        elif fmt == "json":
            data = report_json.build_json(**kw).encode("utf-8")
        else:
            data = report.build_html(**kw).encode("utf-8")
        _write(a, data)
        if case:
            case.audit.append(case.examiner, "report_export", a.out,
                              sha256=hashlib.sha256(data).hexdigest(),
                              details={"audit_ok": res.ok, "audit_entries": res.entries, "format": fmt,
                                       "include_llm": a.include_llm,
                                       "report_parameters": {"schema": 1, "format": fmt, "timezone": a.tz or "UTC",
                                                             "artifact_row_limit": a.max_rows,
                                                             "llm_included": a.include_llm,
                                                             "input_audit_head": res.head,
                                                             "generated_ns": kw["generated_ns"]}})
    finally:
        db.close()
    print(f"{printable(a.out)}: {len(data)} bytes, audit chain {'OK' if res.ok else 'BROKEN'}")
    return EXIT_OK if res.ok else EXIT_INTEGRITY


def cmd_sigma(a: argparse.Namespace) -> int:
    """Sigma rules (YAML) from the case's medium/high findings."""
    case, db, res, _ = _open(a, "sigma")
    try:
        text, n = sigma.export(db.artifacts(), Path(a.case).name, time.time_ns())
        data = text.encode("ascii")
        _write(a, data)
        if case:
            case.audit.append(case.examiner, "sigma_export", a.out, sha256=hashlib.sha256(data).hexdigest(),
                              details={"rules": n, "audit_ok": res.ok})
    finally:
        db.close()
    print(f"{printable(a.out)}: {n} Sigma rules, audit chain {'OK' if res.ok else 'BROKEN'}")
    return EXIT_OK if res.ok else EXIT_INTEGRITY
