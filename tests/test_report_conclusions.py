"""DFIR-44: human interpretations never become tool findings in exported reports."""
import json
from contextlib import closing

import pytest

from analizator.audit import verify
from analizator.casedb import MIGRATIONS, CaseDB
from analizator.cli import main
from analizator.commands import Case
from analizator.contracts.types import Artifact, ImageInfo


def build_case(path):
    with closing(Case(str(path), "Collector", False)) as case:
        case.db.add_evidence(ImageInfo("/evidence/disk.dd", 8, "raw"))
        first = case.db.add_artifact(Artifact("detect.evtx_rules", "evtx_rule_match", "/Security.evtx", 1,
                                             {"severity": "medium", "title": "Synthetic rule"}))
        second = case.db.add_artifact(Artifact("detect.evtx_rules", "evtx_rule_match", "/PrivateSource.evtx", 2,
                                              {"severity": "high"}))
        case.db.add_note("artifact", str(first), "Possible host alias: ordinary hypothesis", "Other Examiner")
    return first, second


def conclusion(path, ident, text, limits):
    return main(["note", "--case", str(path), "--examiner", "Examiner Ada", "--artifact", str(ident),
                 "--limitations", limits, text])


def report(path, out, *opts):
    return main(["report", "--case", str(path), "--examiner", "Report Operator", "--out", str(out), *opts])


def test_html_separates_recorded_conclusions_tools_and_legacy_notes(tmp_path):
    case_path = tmp_path / "demo.noindex"
    first, second = build_case(case_path)
    assert conclusion(case_path, first, "My <script>interpretation</script>", "The second host is not represented.") == 0
    assert conclusion(case_path, second, "My other interpretation", "Source not shown due to report selection.") == 0
    out = tmp_path / "report.html"
    assert report(case_path, out, "--max-rows", "1") == 0
    page = out.read_text("utf-8")
    tool_output, conclusions = page.split("<h2>Examiner conclusions</h2>")
    conclusions, notes = conclusions.split("<h2>Notes</h2>")
    assert "Recorded tool output" in tool_output and "My other interpretation" not in tool_output
    assert "Recorded by: Examiner Ada" in conclusions and "Report Operator" not in conclusions
    assert f"Artifact #{first} (detect.evtx_rules/evtx_rule_match): /Security.evtx" in conclusions
    assert f"Artifact #{second} (source not included in this report)" in conclusions
    assert "/PrivateSource.evtx" not in page
    assert "My &lt;script&gt;interpretation&lt;/script&gt;" in conclusions and "<script>" not in page
    assert "Limitations: The second host is not represented." in conclusions
    assert "ordinary hypothesis" in notes and "ordinary hypothesis" not in conclusions
    events = [json.loads(line)["event"] for line in (case_path / "audit.jsonl").read_text().splitlines()]
    assert [(e["actor"], e["target"]) for e in events if e["action"] == "conclusion_added"] == [
        ("Examiner Ada", f"artifact:{first}"), ("Examiner Ada", f"artifact:{second}"),
    ]
    assert verify(str(case_path / "audit.jsonl")).ok
    with closing(CaseDB(str(case_path / "case.db"), readonly=True)) as db:
        assert len(db.artifacts()) == 2  # conclusions did not become artifacts


def test_source_and_limits_must_be_present(tmp_path):
    case = tmp_path / "demo.noindex"
    first, _ = build_case(case)
    assert conclusion(case, first, "Rejected", " ") == 1
    assert conclusion(case, 900, "Unknown source", "Some limit") == 1
    assert main(["note", "--case", str(case), "--evidence", "1", "--file", "/somewhere",
                 "--limitations", "No unambiguous in-image location", "Rejected"]) == 1
    with closing(CaseDB(str(case / "case.db"), readonly=True)) as db:
        assert len(db.all_notes()) == 1


def test_pdf_keeps_author_sources_and_end_of_long_limit(tmp_path):
    pypdf = pytest.importorskip("pypdf")
    case = tmp_path / "demo.noindex"
    first, _ = build_case(case)
    assert conclusion(case, first, "Examiner observation", "x" * 9000 + " END_OF_LIMITATION") == 0
    out = tmp_path / "report.pdf"
    assert report(case, out) == 0
    text = "\n".join(p.extract_text() for p in pypdf.PdfReader(out, strict=True).pages)
    assert "Examiner conclusions" in text and "Recorded by: Examiner Ada" in text
    assert f"Artifact #{first} (detect.evtx_rules/evtx_rule_match): /Security.evtx" in text
    assert "END_OF_LIMITATION" in text


def test_migration_keeps_older_note_untyped(tmp_path, monkeypatch):
    path = str(tmp_path / "old.db")
    with monkeypatch.context() as patch:
        patch.setattr("analizator.casedb.MIGRATIONS", MIGRATIONS[:-1])
        with closing(CaseDB(path)) as old:
            old._db.execute("INSERT INTO notes VALUES (1, 'artifact', '1', 'A hypothesis', 'Collector', 100)")
            old._db.commit()
    with closing(CaseDB(path)) as upgraded:
        note = upgraded.all_notes()[0]
        assert note["body"] == "A hypothesis" and note["author"] == "Collector"
        assert note["limitations"] is None
