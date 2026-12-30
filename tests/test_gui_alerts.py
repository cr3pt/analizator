import os
from contextlib import closing

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from analizator.commands import Case
from analizator.contracts.types import Artifact
from analizator.gui.app import MainWindow
from analizator.gui.cell_dialog import CellDialog


@pytest.fixture(scope="module")
def qapp():
    return QApplication.instance() or QApplication([])


def test_alerts_list_uses_saved_findings_and_opens_record_details(qapp, tmp_path, monkeypatch):
    folder = str(tmp_path / "alerts.noindex")
    with closing(Case(folder, "analyst", False)) as case:
        high = case.db.add_artifact(Artifact("detect.ransomware", "possible_ransomware_impact", "/docs/note.txt",
                                             100, {"severity": "high"}))
        critical = case.db.add_artifact(Artifact("detect.clamav", "clamav_match", "/x.exe", None,
                                                 {"severity": "critical", "signature": "Fixture.Match"}))
        medium = case.db.add_artifact(Artifact("detect.yara", "yara_match", "/x.exe", 300,
                                               {"severity": "medium", "rule": "different_finding"}))
        for severity in ("low", "info", "-"):
            case.db.add_artifact(Artifact("browser", "browser_visit", "/db", 400, {"severity": severity}))
    win = MainWindow()
    try:
        assert win.open_case(folder, load_evidence=False)
        assert win.session is None
        alerts = win.ct.alerts
        assert "detect.ransomware" in alerts.description.text()
        assert win.tabs.tabText(win.tabs.indexOf(alerts)) == "ALERTS (3)"
        assert [row["id"] for row in alerts.model.rows] == [critical, high, medium]
        assert "Fixture.Match" in alerts.model.rows[0]["finding"]
        assert alerts.view.isColumnHidden(len(alerts.model.columns) - 1)
        assert len(win.artifacts.all_rows) == 6 and len(win.ct.dashboard.all_rows) == 6
        win.artifacts.filter.setText("hidden by artifact filter")
        win.artifacts.apply()
        assert len(win.artifacts.model.rows) == 0 and len(alerts.model.rows) == 3
        win.tabs.setCurrentWidget(alerts)
        alerts.view.selectRow(0)
        assert win.ct.current_target() == ("artifact", str(critical))

        def no_open(*_args):
            pytest.fail("opening alert details must not follow the path into the current image")

        monkeypatch.setattr(win.files, "open_window", no_open)
        monkeypatch.setattr(win, "show_file", no_open)
        path_column = next(i for i, (name, _label) in enumerate(alerts.model.columns) if name == "path")
        alerts.open_cell(0, path_column)
        details = alerts.findChildren(CellDialog)
        assert len(details) == 1 and not hasattr(details[0], "show_button")
        assert "Fixture.Match" in details[0].original
    finally:
        win.close()
        qapp.processEvents()


def test_alerts_updates_after_refresh_and_clears_on_case_change(qapp, tmp_path):
    folder = str(tmp_path / "case-a.noindex")
    empty = str(tmp_path / "case-b.noindex")
    for path in (folder, empty):
        Case(path, "analyst", False).close()
    win = MainWindow()
    try:
        assert win.open_case(folder, load_evidence=False)
        alerts = win.ct.alerts
        assert alerts.all_rows == []
        with closing(Case(folder, "analyst", False)) as case:
            ident = case.db.add_artifact(Artifact("detect.logons", "logon_alert", "/Security.evtx", None,
                                                  {"severity": "medium"}))
        win.refresh_artifacts()
        assert [row["id"] for row in alerts.all_rows] == [ident]
        assert win.tabs.tabText(win.tabs.indexOf(alerts)) == "ALERTS (1)"
        assert win.open_case(empty, load_evidence=False)
        assert alerts.all_rows == []
        assert win.tabs.tabText(win.tabs.indexOf(alerts)) == "ALERTS"
    finally:
        win.close()
        qapp.processEvents()
