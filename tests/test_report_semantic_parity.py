"""Compare reports using independent readers, not the renderer's own intermediate model."""
import json
import re
import shutil
from contextlib import closing
from html.parser import HTMLParser

import pytest

from analizator.cli import main
from analizator.commands import Case
from analizator.contracts.types import Artifact

PAYLOAD = "<b>próba</b> ślad\x1b"
NS = 1_800_000_000_000_000_100
STAMP = "2027-01-15T08:00:00.000000100+00:00"


class HtmlCells(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.pending: list[str] | None = None
        self.cells: list[str] = []

    def handle_starttag(self, tag, _attrs):
        if tag in {"td", "th", "h2", "p"}:
            self.pending = []

    def handle_endtag(self, tag):
        if tag in {"td", "th", "h2", "p"} and self.pending is not None:
            self.cells.append("".join(self.pending))
            self.pending = None

    def handle_data(self, data):
        if self.pending is not None:
            self.pending.append(data)


@pytest.mark.parametrize("broken", [False, True])
def test_same_case_across_json_html_pdf(tmp_path, broken):
    pypdf = pytest.importorskip("pypdf")
    source = tmp_path / "source.noindex"
    with closing(Case(str(source), "Examiner", False)) as case:
        ident = case.db.add_artifact(Artifact("fixture.log", "ordinary", "/internal/synthetic", NS, {"value": PAYLOAD}))
        undated = case.db.add_artifact(Artifact("fixture.log", "without_clock", "/internal/untimed", None, {}))
        case.audit.append("Examiner", "synthetic_setup", "ordinary fixture")
    if broken:
        path = source / "audit.jsonl"
        path.write_text(path.read_text().replace("synthetic_setup", "altered_setup"))
    outputs = {}
    for fmt in ("json", "html", "pdf"):
        directory = tmp_path / fmt / "same.noindex"
        # Separate copies share the exact pre-export audit prefix; every real export appends its own entry.
        shutil.copytree(source, directory)
        out = directory.parent / f"report.{fmt}"
        assert main(["report", "--case", str(directory), "--out", str(out), "--tz", "UTC"]) == (3 if broken else 0)
        outputs[fmt] = out

    parsed = json.loads(outputs["json"].read_text())
    assert parsed["schema"] == "analizator.case-report" and parsed["scope"] == "case_report"
    assert parsed["audit_integrity"]["status"] == ("broken" if broken else "ok")
    table = next(x for x in parsed["blocks"] if x.get("headers", [])[:4] == ["#", "Time", "Severity", "Module"])
    artifact, missing = table["rows"]
    assert artifact[:2] == [ident, STAMP] and artifact[-1] == f"value={PAYLOAD}"
    assert missing[:2] == [undated, None]

    page = outputs["html"].read_text()
    reader = HtmlCells()
    reader.feed(page)
    assert f"value={PAYLOAD[:-1]}\\u001b" in reader.cells and "<b>próba</b>" not in page
    assert STAMP in reader.cells and "without_clock" in reader.cells
    assert re.search(fr"<td>{undated}</td><td></td>", page)
    expected_audit = "AUDIT CHAIN BROKEN" if broken else "Audit chain OK"
    assert any(expected_audit in c for c in reader.cells)

    document = pypdf.PdfReader(outputs["pdf"], strict=True)
    pdf = "\n".join(p.extract_text() for p in document.pages)
    layout = "\n".join(p.extract_text(extraction_mode="layout") for p in document.pages)
    assert re.search(fr"^{undated} +fixture\.log +without_clock +/internal/untimed$", layout, re.M)
    assert expected_audit in pdf and STAMP in pdf and "without_clock" in pdf
    assert r"value=<b>próba</b> \u015blad\u001b" in pdf
    assert all("/Annots" not in page for page in document.pages)
