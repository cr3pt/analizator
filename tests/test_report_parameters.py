"""The report stores bounded, reproducible options without copying raw scan arguments."""
import json
from contextlib import closing

from analizator.audit import verify
from analizator.cli import main
from analizator.commands import Case

PRIVATE = "UNIQUE_SENTINEL_NOT_FOR_EXPORT"


def test_report_records_allowlisted_scan_and_report_settings(tmp_path):
    path = tmp_path / "report.noindex"
    output = tmp_path / "report.html"
    with closing(Case(str(path), "analyst", allow_indexing=False)) as case:
        case.audit.append("analyst", "scan_start", "synthetic-image", details={
            "tool_version": "0.0.1", "partition": 9, "offset": 1048576, "volume": 0, "snapshot": PRIVATE,
            "shadow": None, "detectors": ["evtx", "yara", "clamav", PRIVATE],
            "yara": {"path": PRIVATE, "sha256": "a" * 64}, "clamav": {"lib": PRIVATE, "max_size": 104857600},
            "parser_process": "worker", "args": [PRIVATE], "environment": {"CREDENTIAL": PRIVATE},
            "recovery_key": PRIVATE, "hashdb": PRIVATE,
        })
    audit = path / "audit.jsonl"
    before = verify(str(audit))
    assert main(["report", "--case", str(path), "--out", str(output), "--tz", "Europe/Warsaw", "--max-rows", "2"]) == 0
    page = output.read_text()
    assert "Recorded disk scan parameters" in page and "Named snapshot (name omitted)" in page
    assert "evtx, yara" in page and "104857600" in page and "a" * 64 in page
    assert "Artifact row limit" in page and "Europe/Warsaw" in page
    assert PRIVATE not in page
    last = json.loads(audit.read_text().splitlines()[-1])["event"]
    params = last["details"]["report_parameters"]
    assert last["action"] == "report_export"
    assert params == {"schema": 1, "format": "html", "timezone": "Europe/Warsaw", "artifact_row_limit": 2,
                      "llm_included": False, "input_audit_head": before.head, "generated_ns": params["generated_ns"]}
    assert verify(str(audit)).ok


def test_broken_audit_not_used_for_scan_settings(tmp_path):
    path = tmp_path / "broken.noindex"
    with closing(Case(str(path), "analyst", allow_indexing=False)) as case:
        case.audit.append("analyst", "scan_start", "synthetic-image",
                          details={"detectors": ["evtx"], "yara": {"sha256": "d" * 64}})
    audit = path / "audit.jsonl"
    audit.write_text(audit.read_text().replace("analyst", "modified"))
    before = audit.read_bytes()
    output = tmp_path / "broken.html"
    assert main(["report", "--case", str(path), "--out", str(output)]) == 3
    assert audit.read_bytes() == before
    page = output.read_text()
    assert "Not shown because the audit chain did not verify." in page and "d" * 64 not in page


def test_pdf_and_html_share_report_parameter_projection(tmp_path):
    import pytest

    pypdf = pytest.importorskip("pypdf")
    path = tmp_path / "pdf-case.noindex"
    output = tmp_path / "report.pdf"
    with closing(Case(str(path), "analyst", allow_indexing=False)) as case:
        case.audit.append("analyst", "scan_start", "synthetic-image", details={
            "tool_version": "0.0.1", "partition": 9, "detectors": ["evtx"], "recovery_key": PRIVATE,
        })
    assert main(["report", "--case", str(path), "--out", str(output), "--format", "pdf",
                 "--tz", "UTC", "--max-rows", "200"]) == 0
    text = "\n".join(page.extract_text() for page in pypdf.PdfReader(output).pages)
    assert "Recorded disk scan parameters" in text
    assert "Artifact row limit" in text and "evtx" in text and PRIVATE not in text
