import os
from contextlib import closing

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication, QTableView

from analizator.commands import Case
from analizator.contracts.types import Artifact
from analizator.gui.app import MainWindow
from analizator.gui.cell_dialog import CellDialog
from analizator.gui.finding_scope import file_type_eligible


@pytest.fixture(scope="module")
def qapp():
    return QApplication.instance() or QApplication([])


def test_discrepancies_show_saved_rows_at_all_severities_without_opening_source(qapp, tmp_path, monkeypatch):
    folder, other = (str(tmp_path / name) for name in ("source.noindex", "empty.noindex"))
    Case(other, "analyst", False).close()
    with closing(Case(folder, "analyst", False)) as case:
        mismatch = case.db.add_artifact(Artifact(
            "detect.signature", "extension_mismatch", "/docs/report.rar", 100,
            {"severity": "low", "extension": "rar", "detected": "zip", "category": "archive"}))
        disguised = case.db.add_artifact(Artifact(
            "detect.signature", "disguised_executable_name", "/download/cv.pdf .cmd", 200,
            {"severity": "high", "extension": "cmd", "looks_like": "pdf"}))
        case.db.add_artifact(Artifact("detect.signature", "shortcut_named_like_folder", "/foo.lnk", 300,
                                      {"severity": "high"}))
        case.db.add_artifact(Artifact("other.source", "extension_mismatch", "/other", 400, {"severity": "high"}))

    win = MainWindow()
    try:
        assert win.open_case(folder, load_evidence=False)
        table = win.ct.file_types
        assert win.tabs.tabText(win.tabs.indexOf(table)) == "File type discrepancies (2)"
        assert [row["id"] for row in table.all_rows] == [disguised, mismatch]
        assert [row["extension"] for row in table.all_rows] == ["cmd", "rar"]
        assert [row["detected"] for row in table.all_rows] == ["", "zip"]
        assert [row["looks_like"] for row in table.all_rows] == ["pdf", ""]
        assert {row["id"] for row in win.ct.alerts.all_rows}.isdisjoint({mismatch})
        assert len(win.artifacts.all_rows) == 4  # an extra view, not duplicate artifacts
        win.artifacts.filter.setText("unrelated filter")
        win.artifacts.apply()
        assert len(table.model.rows) == 2

        def no_open(*_args):
            pytest.fail("discrepancy details must not follow the path into the current image")

        monkeypatch.setattr(win.files, "open_window", no_open)
        monkeypatch.setattr(win, "show_file", no_open)
        win.tabs.setCurrentWidget(table)
        table.view.selectRow(0)
        assert win.ct.current_target() == ("artifact", str(disguised))
        path_column = next(i for i, (name, _label) in enumerate(table.model.columns) if name == "path")
        table.open_cell(0, path_column)
        details = table.findChildren(CellDialog)
        assert len(details) == 1 and not hasattr(details[0], "show_button")

        assert win.open_case(other, load_evidence=False)
        assert table.all_rows == []
        assert win.tabs.tabText(win.tabs.indexOf(table)) == "File type discrepancies"
    finally:
        win.close()
        qapp.processEvents()


def test_discrepancies_share_live_review_and_filters_without_showing_unrelated_hits(qapp):
    win = MainWindow()
    try:
        live = win.live_hits
        live.start()
        panel = live.panels[2]
        view = panel.findChild(QTableView)
        model = view.model()
        for kind, module, severity in (("extension_mismatch", "detect.signature", "low"),
                                       ("disguised_executable_name", "detect.signature", "high"),
                                       ("extension_mismatch", "other.source", "high"),
                                       ("shortcut_named_like_folder", "detect.signature", "high")):
            live.receive([severity, kind, f"/{kind}", "", module, "a" * 32, "{}"])
        live.flush()
        assert live.model.rowCount() == 4
        assert model.rowCount() == 2
        reviewed = []
        live.open_hit = reviewed.append
        view.doubleClicked.emit(model.index(1, 0))
        assert len(reviewed) == 1 and file_type_eligible(reviewed[0])
        assert reviewed[0]["kind"] == "disguised_executable_name"
        assert "id" not in reviewed[0]
        bar = live.filters[2]
        bar.set_kind_filter("extension_mismatch")
        assert model.rowCount() == 1
        assert model.data(model.index(0, 1)) == "extension_mismatch"
        live.receive("rollback")
        assert model.rowCount() == 0
    finally:
        win.close()
        qapp.processEvents()
