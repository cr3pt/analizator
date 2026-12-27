import json

import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
from PySide6.QtWidgets import QTableView

from analizator.gui.app import MainWindow
from analizator.gui.filtered_export import save_table


def row(ident, severity, kind, path, *marks):
    return {"id": ident, "severity": severity, "kind": kind, "path": path, "module": "synthetic",
            "detail": "", "time": "", "ts_ns": None, "_review_flags": marks}


def hit(kind, path, severity, key):
    return [severity, kind, path, "", "synthetic", key * 32, '{"origin":"synthetic"}']


def select(combo, value):
    idx = combo.findData(value)
    assert idx >= 0
    combo.setCurrentIndex(idx)


def test_quick_filters_apply_to_live_and_saved_artifacts_and_export(qtbot, tmp_path):
    win = MainWindow()
    qtbot.addWidget(win)
    table = win.artifacts
    table.set_rows([
        row(1, "info", "lnk", "/desk/one", "export"),
        row(2, "high", "lnk", "/desk/two", "export"),
        row(3, "high", "mft", "/desk/three", "important"),
        row(4, "high", "lnk", "/other/four", "export"),
    ])
    view = win.live_hits
    view.start()
    view.receive(hit("lnk", "/desk/live", "high", "1"))
    view.receive(hit("mft", "/more/mft", "info", "2"))
    view.flush()
    pane = view.panels[0].findChild(QTableView)
    proxy = pane.model()
    filters = view.filters[0]
    select(filters.severity, "high")
    select(filters.kind, "lnk")
    assert [r["id"] for r in table.model.rows] == [2, 4]
    assert proxy.rowCount() == 1

    select(filters.mark, "export")
    assert proxy.rowCount() == 0
    view.marked(view.model.rows[0], ("export",))
    qtbot.waitUntil(lambda: proxy.rowCount() == 1)
    view.receive(hit("lnk", "/desk/another", "high", "3"))  # no export mark
    view.receive(hit("shortcut_metadata", "/desk/more", "info", "4"))  # new kind does not reset filters
    view.flush()
    assert proxy.rowCount() == 1
    assert filters.kind.currentData() == "lnk"
    assert filters.kind.findData("shortcut_metadata") >= 0

    table.filter.setText("/DESK/")
    qtbot.waitUntil(lambda: len(table.model.rows) == 1)
    assert [r["id"] for r in table.model.rows] == [2]
    out = tmp_path / "out.noindex"
    out.mkdir()
    save_table(out / "filtered.json", table, view="artifacts", display_tz=None, date=None)
    payload = json.loads((out / "filtered.json").read_text())
    assert payload["row_count"] == 1
    assert payload["filters"]["quick_findings"] == {"severity": "high", "kind": "lnk", "review_mark": "export"}
    assert "/desk/live" not in json.dumps(payload)

    table.set_column_filter("path", frozenset({"/desk/two"}))
    filters.reset()
    assert len(table.model.rows) == 4 and proxy.rowCount() == 4
    assert not table.filter.text() and not table.model.filters
    view.stop()


def test_alert_filters_keep_severity_boundary_and_open_exact_filtered_hit(qtbot, monkeypatch):
    picked = []
    win = MainWindow()
    qtbot.addWidget(win)
    live = win.live_hits
    monkeypatch.setattr(live, "open_hit", picked.append)
    win.ct.alerts.refresh([
        row(1, "critical", "ransomware", "/one", "note"),
        row(2, "medium", "lnk", "/two", "note"),
        row(3, "info", "lnk", "/three", "note"),
    ])
    live.start()
    live.receive(hit("lnk", "/ignored", "info", "1"))
    live.receive(hit("lnk", "/linked", "medium", "2"))
    live.receive(hit("yara", "/high", "high", "3"))
    live.flush()
    pane = live.panels[1].findChild(QTableView)
    proxy = pane.model()
    bar = live.filters[1]
    assert proxy.rowCount() == 2 and bar.severity.findData("info") < 0

    select(bar.severity, "medium")
    select(bar.kind, "lnk")
    select(bar.mark, "note")
    assert [r["id"] for r in win.ct.alerts.model.rows] == [2]
    assert proxy.rowCount() == 0
    live.marked(live.model.rows[1], ("note",))
    qtbot.waitUntil(lambda: proxy.rowCount() == 1)
    pane.doubleClicked.emit(proxy.index(0, 0))
    assert picked == [live.model.rows[1]]
    live.receive("rollback")
    assert proxy.rowCount() == 0 and bar.kind.currentData() == "lnk"
    assert [r["id"] for r in win.ct.alerts.model.rows] == [2]
    live.stop()
