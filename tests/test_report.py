# FILE: tests/test_report.py
import json
import os
import re

from analizator import report
from analizator.audit import verify
from analizator.cli import main
from analizator.commands import Case
from analizator.contracts.types import Artifact, ImageInfo
from analizator.hashing import Digests

EVIL = '<script>alert(1)</script>\x1b[31m"&'


def make_case(tmp_path):
    path = str(tmp_path / "c.noindex")
    case = Case(path, "examiner-1", False)
    case.db.add_evidence(ImageInfo("/ev/disk.dd", 1024, "raw"), Digests(1024, "a" * 32, "b" * 40, "c" * 64))
    case.db.add_artifact(Artifact("macos.tcc", "tcc_permission", EVIL, 5 * 10**18,
                                  {"severity": "medium", "client": EVIL}, ("T1548",)))
    case.db.add_artifact(Artifact("detect.signature", "extension_mismatch", "/b", None, {"severity": "high"}))
    case.db.add_note("artifact", "1", EVIL, "examiner-1")
    case.audit.append("examiner-1", "hash_done", "/ev/disk.dd", sha256="c" * 64)
    case.close()
    return path


def test_report_escapes_hostile_text_and_has_no_active_content(tmp_path, capsys):
    case = make_case(tmp_path)
    out = str(tmp_path / "r.html")
    assert main(["report", "--case", case, "--out", out, "--tz", "Europe/Warsaw"]) == 0
    page = open(out, encoding="utf-8").read()
    assert "<script" not in page and "&lt;script&gt;" in page and "\\u001b" in page and "\x1b" not in page
    assert re.search(r"Content-Security-Policy\" content=\"default-src 'none'", page)
    assert "Audit chain OK" in page and "c" * 64 in page and "Artifacts (2 of 2" in page
    arts = page[page.index("<h2>Artifacts"):]
    assert arts.index("<td>tcc_permission") < arts.index("<td>extension_mismatch") and "sev-medium" in arts
    assert main(["report", "--case", case, "--out", out]) == 1  # exists, no --force
    assert main(["report", "--case", case, "--out", out, "--force"]) == 0
    events = [json.loads(x)["event"] for x in open(os.path.join(case, "audit.jsonl"))]
    assert events[-1]["action"] == "report_export" and len(events[-1]["sha256"]) == 64
    assert verify(os.path.join(case, "audit.jsonl")).ok


def test_report_flags_broken_audit_chain(tmp_path, capsys):
    case = make_case(tmp_path)
    log = os.path.join(case, "audit.jsonl")
    lines = open(log).read().splitlines()
    lines[0] = lines[0].replace("hash_done", "hash_DONE")
    open(log, "w").write("\n".join(lines) + "\n")
    out = str(tmp_path / "r.html")
    assert main(["report", "--case", case, "--out", out]) == 3
    assert "AUDIT CHAIN BROKEN" in open(out, encoding="utf-8").read()


def test_report_requires_existing_case(tmp_path, capsys):
    assert main(["report", "--case", str(tmp_path / "none.noindex"), "--out", str(tmp_path / "x.html")]) == 1
    assert not os.path.exists(tmp_path / "none.noindex" / "case.db")


def test_max_rows_truncates():
    page = report.build_html(case_name="c", examiner="e", generated_ns=0, evidence=[], notes=[],
                             bookmarks=[], audit=[], verify=verify("/nonexistent"), max_rows=1,
                             artifacts=[{"id": i, "module": "m", "kind": "k", "source_path": "/p",
                                         "timestamp_ns": i, "data": {}, "attack": []} for i in range(3)])
    assert "Artifacts (1 of 3" in page
