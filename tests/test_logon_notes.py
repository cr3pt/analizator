"""DFIR-29: audit an analyst hypothesis without modifying saved observations."""
import json
from contextlib import closing

import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
from PySide6.QtWidgets import QApplication

from analizator.commands import Case
from analizator.contracts import Artifact
from analizator.gui import logon_view, runner
from analizator.gui.app import MainWindow


def test_logon_hypotheses_are_notes_not_correlation_inputs(tmp_path, monkeypatch):
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    app = QApplication.instance() or QApplication([])
    path = tmp_path / "logons.noindex"
    with closing(Case(str(path), "examiner", allow_indexing=False)) as case:
        source = case.db.add_artifact(Artifact(
            "windows.evtx", "evtx_event", "/Security.evtx", 1700000000000000001,
            {"computer": "NODE-A", "event_id": 4648, "channel": "Security", "recovered": False},
        ))
        derived = case.db.add_artifact(Artifact(
            "detect.logons", "host_transition", "/Security.evtx", 1700000000000000003,
            {"account": "example", "src_host": "NODE-A", "dst_host": "NODE-B", "source_ids": [source]},
        ))
        case.audit.append("examiner", "scan_done", "synthetic input")
    monkeypatch.setattr(runner, "IN_PROCESS", True)
    window = MainWindow(case=str(path))
    window.examiner = "examiner"
    try:
        logons = window.ct.logons
        window.tabs.setCurrentWidget(logons)
        before = window.case.artifacts()
        assert not logons.note_btn.isEnabled()

        def select(ident):
            row = next(r for r in window.case.artifacts() if r["id"] == ident)
            logons.members.set_rows([row])
            logons.members.view.selectRow(0)
            assert logons.note_btn.isEnabled()

        select(derived)
        monkeypatch.setattr(logon_view, "ask_text", lambda *args: "NODE-A may also be HOST-17")
        actions = logons.note_btn.menu().actions()
        actions[0].trigger()
        select(source)
        monkeypatch.setattr(logon_view, "ask_text", lambda *args: "NODE-A may be 2 seconds ahead")
        actions[1].trigger()
        assert window.case.artifacts() == before
        notes = window.case.annotations()
        assert {(r["target"], r["text"]) for r in notes} == {
            (f"artifact:{derived}", "Possible host alias: NODE-A may also be HOST-17"),
            (f"artifact:{source}", "Possible clock difference: NODE-A may be 2 seconds ahead"),
        }
        audit = [json.loads(line)["event"] for line in (path / "audit.jsonl").read_text().splitlines()]
        assert [(r["actor"], r["target"]) for r in audit if r["action"] == "note_added"] == [
            ("examiner", f"artifact:{derived}"), ("examiner", f"artifact:{source}"),
        ]

        select(source)
        monkeypatch.setattr(logon_view, "ask_text", lambda *args: None)
        actions[0].trigger()
        assert window.case.annotations() == notes
    finally:
        window.close()
        app.processEvents()
