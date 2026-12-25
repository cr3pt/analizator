"""One offline pipeline, with an independent reader for the original public Security log."""
import gzip
import hashlib
import json
import os
import re
from contextlib import closing
from xml.etree import ElementTree

import pytest

from analizator import commands_fs
from analizator.audit import verify
from analizator.cli import main
from analizator.commands import Case
from analizator.contracts.types import ImageInfo
from analizator.hashing import Digests
from tests.test_evtx_public import SAMPLE, SHA256
from tests.test_multihost_case import _fixture_backend


def test_independent_trace_of_exported_conclusion(tmp_path, monkeypatch, capsys):
    evtx = pytest.importorskip("Evtx.Evtx", reason="optional independent decoder: python-evtx==0.8.1")
    pytest.importorskip("PySide6")
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication, QDialog

    from analizator.gui import case_tabs, runner
    from analizator.gui.app import MainWindow
    from analizator.gui.report_preview import ReportPreview
    original = tmp_path / "Security.evtx"
    original_bytes = gzip.decompress(SAMPLE.read_bytes())
    original.write_bytes(original_bytes)
    assert hashlib.sha256(original_bytes).hexdigest() == SHA256
    path = tmp_path / "trace.noindex"
    output = tmp_path / "handoff.noindex"
    output.mkdir()
    with closing(Case(str(path), "Collector", False)) as case:
        evidence_id = case.db.add_evidence(ImageInfo(str(original), len(original_bytes), "raw"),
                                          Digests(len(original_bytes), "", "", SHA256))

    # Feed the actual scanner and EVTX decoder through a test filesystem backed by the exact input file.
    monkeypatch.setattr(commands_fs, "opened", _fixture_backend)
    monkeypatch.setattr(commands_fs, "USE_WORKER", False)
    assert main(["scan", str(original), "--case", str(path),
                 *(f"--no-{name}" for _, name in commands_fs.SCAN_DETECTORS if name != "evtx")]) == 0
    with closing(Case(str(path), "Examiner", False)) as case:
        row, = [r for r in case.db.iter_evtx() if not r["data"].get("recovered") and r["data"]["record_id"] == 755]
        artifact_id = row["id"]

    conclusion = "Record 755 is a successful type 2 logon."
    limits = "This log alone does not establish who physically operated the workstation."
    assert main(["note", "--case", str(path), "--examiner", "Examiner",
                 "--artifact", str(artifact_id), "--limitations", limits, conclusion]) == 0
    report_path = output / "report.json"
    monkeypatch.setattr(runner, "IN_PROCESS", True)
    monkeypatch.setattr(case_tabs, "message", lambda *_a, **_kw: None)

    def approve(dialog):
        assert str(original) in dialog.body.toPlainText()
        assert conclusion in dialog.body.toPlainText()
        assert limits in dialog.body.toPlainText()
        assert not dialog.include_llm.isChecked()
        assert not report_path.exists()
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(ReportPreview, "exec", approve)
    app = QApplication.instance() or QApplication([])
    # Opening the source is covered by scan above; GUI export does not need a native mount.
    monkeypatch.setattr(MainWindow, "load_image", lambda *_args, **_kw: None)
    win = MainWindow(case=str(path))
    try:
        assert win.ct.export_report(str(report_path)) == 0
    finally:
        win.close()
        app.processEvents()
    assert main(["handoff-create", str(output), "--file", report_path.name, "--scope",
                 "Public Security fixture; one recorded conclusion; no evidence files included", "--reviewed"]) == 0
    capsys.readouterr()
    assert main(["handoff-verify", str(output), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["files"] == [{"name": "report.json", "status": "match"}]

    # Reconstruct the claim from the delivered package and separately held original, not from the case DB.
    manifest = json.loads((output / "handoff.json").read_text())
    member, = manifest["files"]
    payload = (output / member["name"]).read_bytes()
    assert (len(payload), hashlib.sha256(payload).hexdigest()) == (member["bytes"], member["sha256"])
    report = json.loads(payload)
    texts = [block["text"] for block in report["blocks"] if "text" in block]
    assert f"Conclusion: {conclusion}" in texts and f"Limitations: {limits}" in texts
    source, = [text for text in texts if text.startswith(f"Source: Artifact #{artifact_id} ")]
    assert source.endswith("/Security.evtx")
    locator, = [t for t in texts if t.startswith("EVTX locator:")]
    expected_evidence, rid, offset = map(
        int, re.fullmatch(r"EVTX locator: evidence #(\d+); partition 0; record (\d+); file byte offset (\d+)\.",
                          locator).groups(),
    )
    registry, = [b["rows"] for b in report["blocks"] if b.get("headers", [])[:4] == ["#", "Path", "Format", "Size"]]
    entry, = [r for r in registry if r[0] == expected_evidence]
    assert expected_evidence == evidence_id and entry[6] == hashlib.sha256(original.read_bytes()).hexdigest()
    # python-evtx walks the original active records independently and produces XML at that exact offset.
    raw, = [record for chunk in evtx.FileHeader(original.read_bytes(), 0).chunks()
            for record in chunk.records() if record.offset() == offset]
    xml = ElementTree.fromstring(raw.xml())
    assert xml.findtext("./{*}System/{*}EventRecordID") == str(rid) == "755"
    assert xml.findtext("./{*}System/{*}EventID") == "4624"
    assert xml.findtext("./{*}EventData/{*}Data[@Name='LogonType']") == "2"
    assert set(p.name for p in output.iterdir()) == {"report.json", "handoff.json"}
    assert original.read_bytes() == original_bytes and verify(str(path / "audit.jsonl")).ok
