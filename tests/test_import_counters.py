"""User-facing import counts over the same revised Chainsaw export."""
import json

import pytest

from analizator.cli import main
from analizator.commands import Case
from analizator.contracts.types import Artifact
from tests.test_chainsaw_import import FIRST, FIRST_NS, SECOND, _aggregate, _document, _row


@pytest.fixture
def revised(tmp_path, capsys):
    case_path = tmp_path / "test.noindex"
    export = tmp_path / "same-name.json"
    case = Case(str(case_path), "exam", False)
    try:
        row = _row(1, FIRST_NS)
        case.db.add_artifact(Artifact("windows.evtx", "evtx_event", "Security.evtx", FIRST_NS, row["data"]))
    finally:
        case.close()

    argv = ["import-detections", "--case", str(case_path), "--engine", "chainsaw", "--input", str(export)]
    export.write_text(json.dumps([_aggregate(_document(FIRST))]), encoding="utf-8")
    assert main(argv) == 0
    export.write_text(json.dumps([_aggregate(_document(FIRST), _document(SECOND, 45))]), encoding="utf-8")
    assert main(argv) == 0
    capsys.readouterr()
    return case_path, export, argv


def test_cli_separates_repeated_position_overlap_and_unlinked(revised, capsys):
    _, _, argv = revised
    assert main([*argv, "--preview"]) == 0
    text = capsys.readouterr().out
    for part in ("Would store: 0", "Linked to EVTX: 1", "Without confirmed EVTX link: 1",
                 "Repeated export positions: 1", "Confirmed overlap with earlier exports: 1"):
        assert part in text
    assert main([*argv, "--json"]) == 0
    stats = json.loads(capsys.readouterr().out)
    assert stats["linked"] == stats["unlinked"] == stats["duplicates_exact"] == stats["duplicates_incremental"] == 1
    assert stats["found"] == 2 and stats["stored"] == stats["correlation_summaries"] == 0


def test_gui_shows_same_counters_in_polish_log(revised, monkeypatch):
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    widgets = pytest.importorskip("PySide6.QtWidgets")
    from analizator.gui import i18n, logon_view, runner
    from analizator.gui.app import MainWindow
    from tests.test_gui_background import wait

    app = widgets.QApplication.instance() or widgets.QApplication([])
    case, export, _ = revised
    monkeypatch.setattr(runner, "IN_PROCESS", False)
    monkeypatch.setattr(logon_view, "pick_open", lambda *_: str(export))
    window = MainWindow(case=str(case))
    old_lang = i18n.language()
    i18n.set_language("pl")
    try:
        tab = window.ct.logons
        tab.engine.setCurrentText("Chainsaw")
        tab.import_btn.click()
        wait(window.scan_job)
        assert window.scan_job.code == 0, window.scan_job.output
        for part in ("Bez pewnego powiązania z EVTX: 1", "Powtórzone pozycje eksportu: 1",
                     "Potwierdzone powtórzenia z wcześniejszych eksportów: 1"):
            assert part in window.log.toPlainText()
            assert part in window.scan_status.text.toolTip()
    finally:
        window.close()
        i18n.set_language(old_lang)
        app.processEvents()
