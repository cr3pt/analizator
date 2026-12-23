# FILE: tests/test_report_pdf.py
import json
import os
import shutil
import subprocess

import pytest
from test_report import EVIL, make_case

from analizator import report_pdf
from analizator.audit import verify
from analizator.cli import main

pypdf = pytest.importorskip("pypdf")


def test_pdf_text_escapes_everything_outside_winansi():
    assert report_pdf.pdf_text("a(b)\\c") == b"(a\\(b\\)\\\\c)"
    assert report_pdf.pdf_text("\x1b[31m żółw é") == b"(\\\\u001b[31m \\\\u017c\xf3\\\\u0142w \xe9)"


def test_cli_pdf_report_parses_and_contains_text(tmp_path, capsys):
    case = make_case(tmp_path)
    out = str(tmp_path / "r.pdf")
    assert main(["report", "--case", case, "--out", out, "--tz", "Europe/Warsaw"]) == 0
    raw = open(out, "rb").read()
    assert raw.startswith(b"%PDF-1.4") and b"/JavaScript" not in raw and b"/OpenAction" not in raw
    reader = pypdf.PdfReader(out, strict=True)
    text = "\n".join(p.extract_text() for p in reader.pages)
    assert "Case report: c.noindex" in text and "Audit chain OK" in text and "tcc_permission" in text
    assert "\\u001b" in text and "<script>" in text  # hostile text shown literally, nothing interpreted
    events = [json.loads(x)["event"] for x in open(os.path.join(case, "audit.jsonl"))]
    assert events[-1]["action"] == "report_export" and events[-1]["details"]["format"] == "pdf"
    if shutil.which("qpdf"):
        assert subprocess.run(["qpdf", "--check", out], capture_output=True).returncode == 0


def test_many_rows_paginate(tmp_path):
    arts = [{"id": i, "module": "m", "kind": "k", "source_path": "/p/" + "x" * (i % 300), "timestamp_ns": i,
             "data": {"severity": "high" if i % 2 else "medium", "note": EVIL * 3}, "attack": []} for i in range(400)]
    pdf = report_pdf.build_pdf(case_name="c", examiner="e", generated_ns=0, evidence=[], notes=[], bookmarks=[],
                               audit=[], verify=verify("/nonexistent"), artifacts=arts)
    path = str(tmp_path / "p.pdf")
    with open(path, "wb") as fh:
        fh.write(pdf)
    reader = pypdf.PdfReader(path, strict=True)
    assert len(reader.pages) > 5 and "page 1/" in reader.pages[0].extract_text()


def test_ad1_evidence_scope_is_visible_in_pdf(tmp_path):
    from analizator.commands import Case
    from analizator.hashing import hash_chunks
    from analizator.isolated_ad1 import LogicalItem

    folder = tmp_path / "ad1.noindex"
    case = Case(str(folder), "Examiner", False)
    try:
        case.db.store_ad1("image.ad1", hash_chunks([b"fixture"]), [LogicalItem(1, 0, "root", 5, 0)], {})
    finally:
        case.close()

    out = tmp_path / "report.pdf"
    assert main(["report", "--case", str(folder), "--out", str(out)]) == 0
    text = " ".join(" ".join(page.extract_text().split()) for page in pypdf.PdfReader(out).pages)
    assert "physical segment files" in text
    assert "FTK Imager logical image checksum" in text
