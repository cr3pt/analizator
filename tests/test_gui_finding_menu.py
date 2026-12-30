import json
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
from PySide6.QtCore import QItemSelectionModel, QSignalBlocker, QTimer
from PySide6.QtWidgets import QApplication, QMenu

from analizator.commands import Case
from analizator.contracts.types import Artifact, FileEntry
from analizator.gui.app import MainWindow
from analizator.gui.assistant_dialog import AssistantDialog
from analizator.gui.casedata import CaseView
from analizator.gui.finding_menu import path_key
from analizator.gui.i18n import tr
from analizator.gui.model import Row


def _setup(qtbot, tmp_path):
    folder = tmp_path / "example.noindex"
    image = str(tmp_path / "device.E01")
    with closing(Case(str(folder), "test", False)) as case:
        case.db._db.execute("INSERT INTO evidence (path,format,size,sha256,added_ns) VALUES (?,?,?,?,0)", (image, "E01", 0, ""))
        origin = {"evidence_id": 1, "partition": 2, "volume": 0, "snapshot": None, "shadow": None,
                  "path_key": path_key(image)}
        for path, part in (("/sample.zip", 2), ("/other.exe", 2), ("/wrong.zip", 3)):
            case.db.add_artifact(Artifact("detect.yara", "yara_match", path,
                                          data={"severity": "high", "scan_origin": {**origin, "partition": part}}))
        case.db._db.commit()
    win = MainWindow()
    qtbot.addWidget(win)
    win.case = CaseView(str(folder))
    win.image = image
    with QSignalBlocker(win.parts):
        win.parts.addItem("Disk", 2)
        win.parts.setCurrentIndex(win.parts.count() - 1)
    win.session = win.files.session = SimpleNamespace(partition_index=2, fs=object(), tz=None, close=lambda: None,
        fs_type="ntfs", children=lambda _: [Row("sample.zip", "/sample.zip", "file", 10, "", "", 22),
                                            Row("other.exe", "/other.exe", "file", 20, "", "", 23)])
    win.files._populate(None, "/")
    win.artifacts.set_rows(win.case.artifacts())
    win.ct.alerts.refresh(win.artifacts.all_rows)
    win.resize(1400, 800)
    win.central.setCurrentWidget(win.tabs)
    win.show()
    return win, folder, image


def _event(folder, image, action, run, partition=2, **fields):
    with closing(Case(str(folder), "test", False)) as case:
        case.audit.append("test", action, image, details={"run_id": run, "partition": partition, **fields})


def _menu(open_menu, name, trigger=False):
    found = {}

    def inspect():
        menu = QApplication.activePopupWidget()
        assert isinstance(menu, QMenu)
        found.update((action.text(), action.isEnabled()) for action in menu.actions() if action.text())
        action = next((a for a in menu.actions() if a.text() == tr(name)), None)
        menu.close()
        if trigger and action and action.isEnabled():
            action.trigger()

    QTimer.singleShot(0, inspect)
    open_menu()
    return found


@pytest.mark.parametrize("alert_tab", [True, False])
def test_finding_menu_selection_and_exact_scope(qtbot, monkeypatch, tmp_path, alert_tab):
    win, folder, image = _setup(qtbot, tmp_path)
    table = win.ct.alerts if alert_tab else win.artifacts
    win.tabs.setCurrentWidget(table)
    table.view.resizeColumnsToContents()
    rows = {row["_source_path"]: i for i, row in enumerate(table.model.rows)}
    explain_calls = []
    monkeypatch.setattr(win, "assistant_dialog", explain_calls.append)

    def opener(path):
        column = next(i for i in range(table.model.columnCount()) if not table.view.isColumnHidden(i))
        idx = table.model.index(rows[path], column)
        return lambda: win.finding_menus.menu(table, table.view.visualRect(idx).center())

    assert not _menu(opener("/sample.zip"), "Explain alert")[tr("Explain alert")]
    _event(folder, image, "scan_start", "preview", preliminary=True)
    _event(folder, image, "scan_done", "preview", status="complete")
    assert not _menu(opener("/sample.zip"), "Explain alert")[tr("Explain alert")]
    _event(folder, image, "scan_start", "full")
    _event(folder, image, "scan_done", "full", status="complete")
    same = _menu(opener("/sample.zip"), "Explain alert")
    assert same[tr("Inspect PDFs in this archive…")] and same[tr("Copy SHA-256")]
    wrong = _menu(opener("/wrong.zip"), "Explain alert")
    assert not wrong[tr("Inspect PDFs in this archive…")] and not wrong[tr("Explain alert")]
    normal = _menu(opener("/other.exe"), "Explain alert")
    assert tr("Inspect PDFs in this archive…") not in normal
    for p in ("/sample.zip", "/other.exe"):
        table.view.selectionModel().select(table.model.index(rows[p], 0),
            QItemSelectionModel.SelectionFlag.Select | QItemSelectionModel.SelectionFlag.Rows)
    assert _menu(opener("/other.exe"), "Explain alerts", trigger=True)[tr("Explain alerts")]
    assert explain_calls == [("explain-selected", {"artifact_ids": sorted(
        table.model.rows[rows[p]]["id"] for p in ("/sample.zip", "/other.exe"))})]
    _event(folder, image, "scan_start", "interrupted")
    assert not win.finding_menus.files_ready()


def test_files_explanation_passes_private_selection_only_after_consent(qtbot, monkeypatch, tmp_path):
    win, folder, image = _setup(qtbot, tmp_path)
    win.tabs.setCurrentWidget(win.files)
    win.files.tree.resizeColumnToContents(0)
    _event(folder, image, "scan_start", "full")
    _event(folder, image, "scan_done", "full", status="complete")
    picked = []
    monkeypatch.setattr(win, "assistant_dialog", picked.append)
    tree = win.files.tree
    tree.topLevelItem(0).setSelected(True)
    tree.topLevelItem(1).setSelected(True)
    name = "Explain where these files came from and what they do"
    assert _menu(lambda: win.files._context_menu(tree.visualItemRect(tree.topLevelItem(0)).center()),
                 name, trigger=True)[tr(name)]
    assert len(picked) == 1
    assert {rec["path"] for rec in picked[0][1]["files"]} == {"/sample.zip", "/other.exe"}
    calls = []

    def run(job):
        request = Path(job.args[job.args.index("--selection-file") + 1])
        assert json.loads(request.read_text(encoding="utf-8")) == picked[0][1]
        assert request.stat().st_mode & 0o077 == 0
        assert "/sample.zip" not in repr(job)
        calls.append(request)
        return 0, ['{"generated_by_llm":true,"answer":"local","claims":[],"attack":[],"gaps":[]}']

    dialog = AssistantDialog(win, run, selection=picked[0])
    qtbot.addWidget(dialog)
    assert dialog.ask() == 1 and calls == []
    dialog.consent.setChecked(True)
    assert dialog.ask() == 0 and len(calls) == 1 and not calls[0].exists()
    assert dialog.answer_view.toPlainText() == "local"


def test_pdf_menu_supports_verified_zip_disguised_with_another_extension(qtbot, tmp_path):
    win, folder, image = _setup(qtbot, tmp_path)
    assert not win.finding_menus._is_pdf_archive("/renamed.rar")
    with closing(Case(str(folder), "test", False)) as case:
        case.db.add_artifact(Artifact("detect.signature", "extension_mismatch", "/renamed.rar", data={
            "detected": "zip", "category": "archive", "scan_origin": {"evidence_id": 1, "partition": 2,
                "volume": 0, "snapshot": None, "shadow": None, "path_key": path_key(image)}
        }))
        case.db.add_artifact(Artifact("detect.signature", "extension_mismatch", "/wrong.bin", data={
            "detected": "zip", "category": "archive", "scan_origin": {"evidence_id": 1, "partition": 3,
                "volume": 0, "snapshot": None, "shadow": None, "path_key": path_key(image)}
        }))
    win.artifacts.set_rows(win.case.artifacts())
    assert win.finding_menus._is_pdf_archive("/renamed.rar")
    assert not win.finding_menus._is_pdf_archive("/wrong.bin")
    with closing(Case(str(folder), "test", False)) as case:
        case.db.add_artifact(Artifact("detect.signature", "extension_mismatch", "/renamed.jpg", data={
            "detected": "rar", "category": "archive", "scan_origin": {"evidence_id": 1, "partition": 2,
                "volume": 0, "snapshot": None, "shadow": None, "path_key": path_key(image)}
        }))
    win.artifacts.set_rows(win.case.artifacts())
    assert win.finding_menus._is_documents_archive("/renamed.jpg")
    assert not win.finding_menus._is_pdf_archive("/renamed.jpg")
    assert not win.finding_menus._is_documents_archive("/wrong.bin")


def test_custom_vm_menu_requires_completed_scope_and_one_file(qtbot, monkeypatch, tmp_path):
    from analizator.gui import vm_scan

    win, folder, image = _setup(qtbot, tmp_path)
    win.tabs.setCurrentWidget(win.files)
    calls = []

    def inspect(_parent, target, path, *, current):
        assert current()
        calls.append((target.image, target.partition, target.volume, path))
        fs = win.session.fs
        try:
            win.session.fs = object()
            assert not current()
        finally:
            win.session.fs = fs

    monkeypatch.setattr(vm_scan, "inspect_custom", inspect)
    monkeypatch.setattr(win.files.tabs, "show_file", lambda *_: None)
    tree = win.files.tree
    tree.resizeColumnToContents(0)
    item = tree.topLevelItem(0)
    def opener():
        win.files._context_menu(tree.visualItemRect(item).center())

    name = "Run Custom rule in VM…"
    assert not _menu(opener, name, trigger=True)[tr(name)]
    _event(folder, image, "scan_start", "full")
    _event(folder, image, "scan_done", "full", status="complete")
    assert _menu(opener, name, trigger=True)[tr(name)]
    assert calls == [(image, 2, 0, "/sample.zip")]
    tree.topLevelItem(1).setSelected(True)
    assert not _menu(opener, name, trigger=True)[tr(name)]
    assert len(calls) == 1


@pytest.mark.parametrize("alert_tab", [True, False])
def test_file_actions_before_full_scan(qtbot, monkeypatch, tmp_path, alert_tab):
    from analizator.gui import finding_menu

    win, folder, image = _setup(qtbot, tmp_path)
    _event(folder, image, "scan_start", "interrupted")
    table = win.ct.alerts if alert_tab else win.artifacts
    win.tabs.setCurrentWidget(table)
    table.view.resizeColumnsToContents()
    column = next(c for c in range(table.model.columnCount()) if not table.view.isColumnHidden(c))

    def click(path, action):
        i = next(i for i, row in enumerate(table.model.rows) if row["_source_path"] == path)
        pos = table.view.visualRect(table.model.index(i, column)).center()
        return _menu(lambda: win.finding_menus.menu(table, pos), action, trigger=True)

    jump = "Go to file creation on the timeline"
    actions = ("Go to file", jump, "Copy SHA-256", "Analyze file in VM…", "Export...", "Hash list...")
    wrong_menu = click("/wrong.zip", "")
    assert not any(wrong_menu[tr(name)] for name in actions)
    path = "/sample.zip"
    calls = []
    win.session.fs = SimpleNamespace(stat=lambda p: (FileEntry(p, 22, "file", 10, mtime_ns=10, btime_ns=20), {}))
    monkeypatch.setattr(win, "copy_file_sha256", lambda p, identity: calls.append((p, identity)))
    monkeypatch.setattr(win, "inspect_image_vm", calls.append)
    monkeypatch.setattr(finding_menu, "export_selected", lambda w, selected: calls.append(selected[1:]))
    monkeypatch.setattr(finding_menu, "hash_list", lambda w, selected: calls.append(selected[1:]))
    monkeypatch.setattr(win.files.tabs, "show_file", lambda *_: None)
    for name in actions[2:]:
        assert click(path, name)[tr(name)]
    assert calls == [(path, (22, 10)), path, (path, False), (path, False)]
    click(path, "Go to file")
    assert win.tabs.currentWidget() is win.files
    win.tabs.setCurrentWidget(table)
    win.ct.timeline.filter.setText("unrelated")
    click(path, jump)
    assert win.tabs.currentWidget() is win.ct.timeline
    selected = win.ct.timeline.selected()
    assert selected["path"] == path and selected["ts_ns"] == 20 and selected["macb"] == "...B"

    source = next(r for r in table.model.rows if r["_source_path"] == path)
    wrong = {**source, "_source_origin": {**source["_source_origin"], "partition": 3}, "ts_ns": 1}
    win.ct.timeline.set_rows([wrong, {**source, "ts_ns": 5}])
    win.session.fs.stat = lambda p: (FileEntry(p, 22, "file", 10, mtime_ns=10), {})
    win.finding_menus.file_creation(path)
    assert win.ct.timeline.selected()["ts_ns"] == 5
    assert win.statusBar().currentMessage() == tr("Creation time unavailable. Showing the earliest recorded trace.")


def test_process_tree_opens_from_saved_alert_without_disk_session(qtbot, tmp_path, monkeypatch):
    from analizator.gui import process_tree_view

    win, _, _ = _setup(qtbot, tmp_path)
    row = win.ct.alerts.all_rows[0]
    win.files.session = win.session = None
    opened = []
    monkeypatch.setattr(process_tree_view, "show_tree", lambda *args: opened.append(args))
    for mode in ("", "parent", "child"):
        win.finding_menus.finding_tree(win.case, row, mode)
        assert opened[-1] == (win, row["_source_origin"], row["_source_path"], row["id"], mode)
