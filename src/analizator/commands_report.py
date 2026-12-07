# FILE: src/analizator/commands_report.py
"""`analizator report`: HTML report of a case directory (T-019). Reads the case, writes one file."""
import argparse
import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any

from analizator import report
from analizator.audit import verify
from analizator.casedb import CaseDB
from analizator.commands import EXIT_INTEGRITY, EXIT_OK, _case
from analizator.commands_fs import _check_tz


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


def cmd_report(a: argparse.Namespace) -> int:
    _check_tz(a.tz)
    if not a.case:
        raise ValueError("--case is required for report")
    if not (Path(a.case) / "case.db").is_file():
        raise ValueError(f"no case database in {a.case}")
    audit_path = str(Path(a.case) / "audit.jsonl")
    res = verify(audit_path)
    # A broken audit log is never appended to: the report is still written, without an entry.
    case = _case(a) if res.ok else None
    db = case.db if case else CaseDB(str(Path(a.case) / "case.db"))
    try:
        page = report.build_html(
            case_name=Path(a.case).name, examiner=case.examiner if case else (a.examiner or "-"),
            generated_ns=time.time_ns(), evidence=db.list_evidence(), artifacts=db.artifacts(),
            notes=db.all_notes(), bookmarks=db.list_bookmarks(),
            audit=read_audit(audit_path), verify=res, tz=a.tz, max_rows=a.max_rows)
        data = page.encode("utf-8")
        with open(a.out, "wb" if a.force else "xb") as fh:
            fh.write(data)
        if case:
            case.audit.append(case.examiner, "report_export", a.out,
                              sha256=hashlib.sha256(data).hexdigest(),
                              details={"audit_ok": res.ok, "audit_entries": res.entries})
    finally:
        db.close()
    print(f"{a.out}: {len(data)} bytes, audit chain {'OK' if res.ok else 'BROKEN'}")
    return EXIT_OK if res.ok else EXIT_INTEGRITY
