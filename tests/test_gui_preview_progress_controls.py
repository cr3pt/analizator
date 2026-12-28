from types import SimpleNamespace

import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QDialogButtonBox

from analizator.gui import jobs, runner
from analizator.gui.app import MainWindow
from analizator.gui.background import BackgroundJob
from analizator.gui.file_tabs import FileTabs
from analizator.gui.files_view import FilesView
from analizator.gui.i18n import tr
from analizator.gui.model import Row
from analizator.gui.preview_window import PreviewWindow


def test_preview_close_keeps_current_file_and_restores_pane(qtbot, monkeypatch):
    view = FilesView()
    qtbot.addWidget(view)
    view.resize(1200, 620)
    node = Row("report.txt", "/report.txt", "file", 12, "", "", 1, (None,) * 4)
    session = SimpleNamespace(tz=None, fs_type="ntfs", reference=lambda: (None, ""), children=lambda _: [node])
    monkeypatch.setattr(FileTabs, "show_file", lambda *_: None)
    view.show()
    view.show_root(session)
    assert view.reveal("/report.txt")
    assert view.preview_pane.isVisible()
    close = view.tabs.header.close_btn
    assert close.accessibleName() == tr("Close file preview")
    qtbot.mouseClick(close, Qt.MouseButton.LeftButton)
    assert view.preview_pane.isHidden() and view.show_preview_btn.isVisible()
    assert view.current_path() == "/report.txt" and view.session is session
    qtbot.mouseClick(view.show_preview_btn, Qt.MouseButton.LeftButton)
    assert view.preview_pane.isVisible() and view.show_preview_btn.isHidden()
    close.click()
    assert view.reveal("/report.txt") and view.preview_pane.isVisible()
    popup = PreviewWindow(session, "/report.txt", view)
    popup.show()
    assert popup.tabs.header.close_btn.isVisible()
    with qtbot.waitSignal(popup.destroyed, timeout=1000):
        popup.tabs.header.close_btn.click()


def test_pin_progress_below_evidence_and_unpin_without_losing_state(qtbot, monkeypatch, tmp_path):
    win = MainWindow()
    qtbot.addWidget(win)
    monkeypatch.setattr(runner, "IN_PROCESS", True)
    assert win.new_case(str(tmp_path / "view.noindex"))
    win.show()
    progress = win.scan_progress
    area = win.panel.scan_progress_area
    bg = BackgroundJob(win, jobs.Job("test scan", ("scan",)))
    progress.track(bg)
    bg.checklist.emit({"rows": [("signatures", "active")]})
    win.show_scan_progress()
    assert progress.isVisible() and progress.isWindow()
    qtbot.mouseClick(progress.pin_btn, Qt.MouseButton.LeftButton)
    assert progress.isVisible() and not progress.isWindow()
    assert win.case_dock.isVisible() and area.widget() is progress and area.isVisible()
    assert area.y() > win.panel.locations.y()
    assert progress.table.rowCount() == 1
    assert "signatures" in progress._running[id(bg)].checklist
    win.case_fold.click()
    assert win.case_dock.isHidden()
    win.show_scan_progress()
    assert win.case_dock.isVisible() and progress.isVisible()
    assert progress.close_pinned_btn.isVisible()
    qtbot.mouseClick(progress.close_pinned_btn, Qt.MouseButton.LeftButton)
    assert not progress.isVisible() and area.isHidden() and bg.running
    assert area.widget() is None
    win.show_scan_progress()
    assert progress.isVisible() and progress.isWindow()
    assert not progress.close_pinned_btn.isVisible()
    progress.pin_btn.click()
    assert not progress.isWindow() and area.widget() is progress
    qtbot.keyClick(progress.pin_btn, Qt.Key.Key_Escape)
    assert area.isHidden() and area.widget() is None and bg.running
    win.show_scan_progress()
    assert progress.isVisible() and progress.isWindow()
    progress.pin_btn.click()
    progress.pin_btn.click()
    assert progress.isVisible() and progress.isWindow() and area.widget() is None
    bg.checklist.emit({"name": "signatures", "state": "done"})
    progress.end(bg, "done")
    assert progress.table.rowCount() == 1
    assert progress.table.item(0, 1).text() == tr("done")
    progress.close()


def test_pinned_progress_is_accessible_when_no_evidence_panel(qtbot):
    win = MainWindow()
    qtbot.addWidget(win)
    win.resize(1100, 750)
    win.show()
    win.case_panel_action.setEnabled(True)
    win.show_scan_progress()
    win.scan_progress.pin_btn.click()
    assert not win.scan_progress.isWindow()
    win.case_panel_action.setEnabled(False)
    win.show_scan_progress()
    assert win.scan_progress.isVisible() and win.scan_progress.isWindow()
    assert not win.scan_progress.pin_btn.isEnabled()
    assert win.panel.scan_progress_area.widget() is None


def test_active_scans_appear_only_in_pinned_progress(qtbot, monkeypatch, tmp_path):
    win = MainWindow()
    qtbot.addWidget(win)
    monkeypatch.setattr(runner, "IN_PROCESS", True)
    assert win.new_case(str(tmp_path / "scans.noindex"))
    win.resize(1200, 800)
    win.show()
    progress = win.scan_progress
    area = win.panel.scan_progress_area
    assert progress.isHidden() and area.isHidden()

    finished = BackgroundJob(win, jobs.Job("Old scan", ("scan",)))
    progress.track(finished)
    progress.end(finished, "done")
    disk = BackgroundJob(win, jobs.Job("Disk <sample>", ("scan",)))
    progress.track(disk)
    win.scan_status.watch(disk)
    disk.progress.emit("File signatures (40% ETA ~12 s)")
    assert progress.isHidden() and area.isHidden()

    qtbot.mouseClick(win.scan_status.progress_btn, Qt.MouseButton.LeftButton)
    assert progress.isWindow() and progress.active_summary.isHidden()
    qtbot.mouseClick(progress.pin_btn, Qt.MouseButton.LeftButton)
    assert area.isVisible() and progress.active_summary.isVisible()
    assert area.y() > win.panel.locations.y()
    assert progress.active_summary.text().startswith("Disk <sample>\n40%")
    progress.table.selectRow(1)
    assert progress.table.item(1, 0).text() == "Old scan"
    disk.progress.emit("File signatures (60% ETA ~8 s)")
    qtbot.waitUntil(lambda: "60%" in progress.active_summary.text(), timeout=2500)
    assert "Old scan" not in progress.active_summary.text()

    progress.buttons.button(QDialogButtonBox.StandardButton.Close).click()
    assert area.isHidden() and disk.running
    qtbot.mouseClick(win.scan_status.progress_btn, Qt.MouseButton.LeftButton)
    assert progress.isVisible() and progress.isWindow()
    qtbot.mouseClick(progress.pin_btn, Qt.MouseButton.LeftButton)
    assert "60%" in progress.active_summary.text()
    progress.end(disk, "done")
    assert progress.active_summary.text() == tr("No active scans.")
    assert progress.table.rowCount() == 2
