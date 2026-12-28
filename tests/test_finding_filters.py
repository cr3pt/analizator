import json

import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
from PySide6.QtCore import QPoint, Qt
from PySide6.QtWidgets import QApplication, QLineEdit, QMenu, QPushButton, QTableView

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


@pytest.mark.parametrize("only_alerts", (False, True))
def test_text_scope_finds_literal_middle_of_path_and_details(qtbot, tmp_path, only_alerts):
    win = MainWindow()
    qtbot.addWidget(win)
    first = row(1, "high", "lnk", "/drive/My[Folder].data/file.txt")
    second = {**row(2, "high", "lnk", "/drive/other.txt"), "detail": '{"target":"my[folder].data"}'}
    if only_alerts:
        win.ct.alerts.refresh([first, second])
        table = win.ct.alerts
    else:
        table = win.artifacts
        table.set_rows([first, second])

    live = win.live_hits
    live.start()
    live.receive(hit("lnk", "/drive/My[Folder].data/file.txt", "high", "1"))
    live.receive([*hit("lnk", "/drive/other.txt", "high", "2")[:6], second["detail"]])
    live.flush()
    scope = live.filters[int(only_alerts)].search_in
    proxy = live.panels[int(only_alerts)].findChild(QTableView).model()
    table.filter.setText("[FOLDER].D")
    qtbot.waitUntil(lambda: proxy.text == "[folder].d")
    # Default spans all columns, even hidden saved details and the live detail payload.
    assert sorted(r["id"] for r in table.model.rows) == [1, 2]
    assert proxy.rowCount() == 2

    select(scope, "path")
    assert [r["id"] for r in table.model.rows] == [1]
    assert proxy.rowCount() == 1
    assert proxy.mapToSource(proxy.index(0, 0)).row() == 0

    select(scope, "details")
    assert [r["id"] for r in table.model.rows] == [2]
    assert proxy.rowCount() == 1
    assert proxy.mapToSource(proxy.index(0, 0)).row() == 1

    if not only_alerts:
        out = tmp_path / "out.noindex"
        out.mkdir()
        target = out / "details.json"
        save_table(target, table, view="artifacts", display_tz=None, date=None)
        export = json.loads(target.read_text())
        assert export["filters"]["text_search_columns"] == ["summary", "detail"]
        assert export["row_count"] == 1
        assert "detail" not in export["rows"][0]

    live.filters[int(only_alerts)].reset()
    assert scope.currentData() == ""
    assert table.filter.text() == ""
    assert proxy.rowCount() == len(table.model.rows) == 2


def test_click_live_headers_to_filter_path_or_details(qtbot):
    win = MainWindow()
    qtbot.addWidget(win)
    win.resize(1500, 900)
    win.central.setCurrentWidget(win.tabs)
    win.tabs.setCurrentWidget(win.artifacts)
    win.show()
    table = win.artifacts
    table.set_rows([
        row(1, "high", "lnk", "/one/Partial.BAK/another"),
        {**row(2, "high", "lnk", "/two"), "detail": '{"argument":"SomePartial.BAKtext"}'},
    ])
    live = win.live_hits
    live.start()
    live.receive(hit("lnk", "/one/Partial.BAK/another", "high", "1"))
    live.receive([*hit("lnk", "/two", "high", "2")[:6], '{"argument":"SomePartial.BAKtext"}'])
    live.flush()
    view = live.panels[0].findChild(QTableView)
    header = view.horizontalHeader()
    proxy = view.model()
    qtbot.waitUntil(header.isVisible)

    def click_header(column):
        pos = header.filter_rect(column).center()
        qtbot.mouseClick(header.viewport(), Qt.MouseButton.LeftButton, pos=pos)
        popup = QApplication.activePopupWidget()
        assert isinstance(popup, QMenu)
        assert popup.objectName() == "liveFindingTextFilter"
        edit = popup.findChild(QLineEdit)
        assert edit is not None
        return popup, edit

    popup, edit = click_header(2)
    qtbot.keyClicks(edit, "TIAL.b")
    qtbot.keyClick(edit, Qt.Key.Key_Return)
    assert proxy.rowCount() == 1
    assert proxy.mapToSource(proxy.index(0, 0)).row() == 0
    assert proxy.headerData(2, Qt.Orientation.Horizontal).endswith("✓")
    assert [r["id"] for r in table.model.rows] == [1]

    popup, edit = click_header(3)
    qtbot.keyClicks(edit, "TIAL.b")
    qtbot.keyClick(edit, Qt.Key.Key_Return)
    assert proxy.rowCount() == 1
    assert proxy.mapToSource(proxy.index(0, 0)).row() == 1
    assert proxy.headerData(3, Qt.Orientation.Horizontal).endswith("✓")
    assert proxy.headerData(2, Qt.Orientation.Horizontal).endswith("▼")
    assert [r["id"] for r in table.model.rows] == [2]

    popup, edit = click_header(3)
    assert edit.text() == "TIAL.b"
    clear, _ = popup.findChildren(QPushButton)
    qtbot.mouseClick(clear, Qt.MouseButton.LeftButton)
    assert proxy.rowCount() == len(table.model.rows) == 2
    assert proxy.headerData(3, Qt.Orientation.Horizontal).endswith("▼")


@pytest.mark.parametrize("only_alerts", (False, True))
def test_click_live_kind_header_filters_exact_types_without_resetting_text(qtbot, only_alerts):
    win = MainWindow()
    qtbot.addWidget(win)
    win.resize(1500, 900)
    table = win.ct.alerts if only_alerts else win.artifacts
    win.central.setCurrentWidget(win.tabs)
    win.tabs.setCurrentWidget(table)
    win.show()
    table.set_rows([
        row(1, "high", "lnk", "/desk/link"),
        row(2, "high", "lnk_info", "/desk/info"),
        row(3, "high", "saved_only", "/desk/other"),
    ])
    live = win.live_hits
    live.start()
    live.receive(hit("lnk", "/desk/live", "high", "1"))
    live.receive(hit("lnk", "/other/live", "high", "2"))
    live.receive(hit("lnk_info", "/desk/live-info", "high", "3"))
    live.receive(hit("info_artifact", "/desk/info-artifact", "info", "4"))
    live.flush()
    view = live.panels[int(only_alerts)].findChild(QTableView)
    header = view.horizontalHeader()
    proxy = view.model()
    bar = live.filters[int(only_alerts)]
    bar.set_text_filter("path", "/desk/")
    qtbot.waitUntil(header.isVisible)
    assert proxy.headerData(1, Qt.Orientation.Horizontal).endswith("▼")

    def options():
        pos = header.filter_rect(1).center()
        qtbot.mouseClick(header.viewport(), Qt.MouseButton.LeftButton, pos=pos)
        popup = QApplication.activePopupWidget()
        assert isinstance(popup, QMenu) and popup.objectName() == "liveFindingKindFilter"
        return popup, {action.data(): action for action in popup.actions()}

    popup, actions = options()
    expected = {"", "lnk", "lnk_info"} if only_alerts else {"", "lnk", "lnk_info", "info_artifact"}
    assert actions.keys() == expected
    assert actions["lnk_info"].text() == "lnk_info"
    qtbot.mouseClick(popup, Qt.MouseButton.LeftButton, pos=popup.actionGeometry(actions["lnk"]).center())
    assert proxy.rowCount() == 1
    assert [r["id"] for r in table.model.rows] == [1]
    assert bar.kind.currentData() == "lnk" and table.filter.text() == "/desk/"
    assert proxy.headerData(1, Qt.Orientation.Horizontal).endswith("✓")
    assert proxy.headerData(2, Qt.Orientation.Horizontal).endswith("✓")

    live.receive(hit("new_artifact", "/desk/new", "high", "5"))
    live.flush()
    popup, actions = options()
    assert actions.keys() == expected | {"new_artifact"}
    assert actions["lnk"].isChecked()
    qtbot.mouseClick(popup, Qt.MouseButton.LeftButton, pos=popup.actionGeometry(actions[""]).center())
    assert not bar.kind.currentData()
    assert proxy.headerData(1, Qt.Orientation.Horizontal).endswith("▼")
    assert proxy.rowCount() == (3 if only_alerts else 4)
    assert table.filter.text() == "/desk/"


def test_scan_stage_filters_saved_and_live_by_source_not_kind(qtbot, tmp_path):
    win = MainWindow()
    qtbot.addWidget(win)
    table = win.artifacts
    table.set_rows([
        {**row(1, "high", "match", "/desk/yara"), "module": "detect.yara"},
        {**row(2, "high", "match", "/desk/av"), "module": "detect.clamav"},
        {**row(3, "high", "extension_mismatch", "/desk/signature"), "module": "detect.signature"},
        {**row(4, "high", "auth_event", "/desk/login"), "module": "linux.auth"},
        {**row(5, "high", "match", "/desk/import"), "module": "import.example"},
    ])
    live = win.live_hits
    live.start()
    for i, (module, kind) in enumerate((
        ("detect.yara", "match"), ("detect.clamav", "match"), ("macos.auth", "auth_event"),
        ("windows.evtx", "evtx_event"),
    ), 1):
        event = hit(kind, f"/desk/live-{i}", "high", str(i))
        event[4] = module
        live.receive(event)
    live.flush()
    filters = live.filters[0]
    proxy = live.panels[0].findChild(QTableView).model()
    assert {filters.stage.itemData(i) for i in range(filters.stage.count())} == {
        "", "yara", "clamav", "signatures", "authlog", "import.example", "evtx",
    }
    assert filters.stage.itemText(filters.stage.findData("yara")) == "YARA"
    select(filters.stage, "authlog")
    assert [r["id"] for r in table.model.rows] == [4]
    assert proxy.rowCount() == 1
    assert proxy.mapToSource(proxy.index(0, 0)).row() == 2

    select(filters.stage, "yara")
    select(filters.kind, "match")
    assert proxy.rowCount() == 1 and proxy.mapToSource(proxy.index(0, 0)).row() == 0
    assert [r["id"] for r in table.model.rows] == [1]
    out = tmp_path / "out.noindex"
    out.mkdir()
    target = out / "filtered.json"
    save_table(target, table, view="artifacts", display_tz=None, date=None)
    payload = json.loads(target.read_text())
    assert payload["row_count"] == 1
    assert payload["filters"]["quick_findings"] == {"scan_stage": "yara", "kind": "match"}

    live.receive("rollback")
    assert proxy.rowCount() == 0
    assert filters.stage.findData("evtx") < 0 and filters.stage.currentData() == "yara"
    assert live.filters[1].stage.currentData() == ""
    filters.reset()
    assert len(table.model.rows) == 5 and filters.stage.currentData() == ""
    live.stop()


@pytest.mark.parametrize("only_alerts", (False, True))
def test_sort_severity_beside_filter_in_saved_and_live(qtbot, monkeypatch, only_alerts):
    from analizator.gui.filter_popup import FilterPopup

    win = MainWindow()
    qtbot.addWidget(win)
    win.resize(1400, 900)
    table = win.ct.alerts if only_alerts else win.artifacts
    win.central.setCurrentWidget(win.tabs)
    win.tabs.setCurrentWidget(table)
    win.show()
    levels = ("high", "critical", "medium")
    data = [row(i, severity, "lnk", f"/{severity}") for i, severity in enumerate(levels, 1)]
    if only_alerts:
        table.refresh(data)
    else:
        table.set_rows(data)

    def click(view, column, filter_button=False):
        header = view.horizontalHeader()
        qtbot.waitUntil(header.isVisible)
        point = (header.filter_rect(column).center() if filter_button else
                 QPoint(header.sectionViewportPosition(column) + 10, header.height() // 2))
        qtbot.mouseClick(header.viewport(), Qt.MouseButton.LeftButton, pos=point)

    key = "alert_level" if only_alerts else "severity"
    column = [name for name, _ in table.model.columns].index(key)
    opened = []
    monkeypatch.setattr(FilterPopup, "exec", lambda popup: opened.append(popup) or 0)
    click(table.view, column)
    assert [r["severity"] for r in table.model.rows] == ["medium", "high", "critical"]
    click(table.view, column)
    assert [r["severity"] for r in table.model.rows] == ["critical", "high", "medium"]
    assert not opened
    click(table.view, column, filter_button=True)
    assert len(opened) == 1
    assert table.model.order == (key, True)

    live = win.live_hits
    live.start()
    for i, severity in enumerate(levels, 1):
        live.receive(hit("lnk", f"/{severity}", severity, str(i)))
    live.flush()
    view = live.panels[int(only_alerts)].findChild(QTableView)
    proxy = view.model()
    click(view, 0)
    assert [proxy.index(i, 0).data() for i in range(3)] == ["medium", "high", "critical"]
    click(view, 0)
    assert [proxy.index(i, 0).data() for i in range(3)] == ["critical", "high", "medium"]
    click(view, 0, filter_button=True)
    popup = QApplication.activePopupWidget()
    assert popup.objectName() == "liveFindingSeverityFilter"
    next(action for action in popup.actions() if action.data() == "high").trigger()
    popup.close()
    assert proxy.rowCount() == 1 and proxy.index(0, 0).data() == "high"
    assert proxy.sortOrder() == Qt.SortOrder.DescendingOrder and proxy.sortColumn() == 0
    assert [r["severity"] for r in table.model.rows] == ["high"]
