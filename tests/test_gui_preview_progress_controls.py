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
    progress.buttons.button(QDialogButtonBox.StandardButton.Close).click()
    assert not progress.isVisible() and area.isHidden() and bg.running
    win.case_fold.click()
    assert win.case_dock.isHidden()
    win.show_scan_progress()
    assert win.case_dock.isVisible() and progress.isVisible()
    qtbot.keyClick(progress.pin_btn, Qt.Key.Key_Escape)
    assert area.isHidden() and bg.running
    win.show_scan_progress()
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


def test_active_scans_remain_under_evidence_with_progress_closed(qtbot, monkeypatch, tmp_path):
    win = MainWindow()
    qtbot.addWidget(win)
    monkeypatch.setattr(runner, "IN_PROCESS", True)
    assert win.new_case(str(tmp_path / "scans.noindex"))
    win.resize(1200, 800)
    win.show()
    progress = win.scan_progress
    panel = win.panel
    assert panel.active_scans_empty.isVisible()
    assert progress.isHidden() and panel.active_scans.isHidden()
    assert not win._active_scan_timer.isActive()

    maintenance = BackgroundJob(win, jobs.Job("Not a scan", ("correlate",)))
    progress.track(maintenance)
    assert panel.active_scans.isHidden()

    disk = BackgroundJob(win, jobs.Job("Disk <sample>", ("scan",)))
    memory = BackgroundJob(win, jobs.Job("Memory sample", ("memory", "scan")))
    progress.track(disk)
    progress.track(memory)
    assert panel.active_scans.isVisible() and panel.active_scans.y() > panel.locations.y()
    assert panel.active_scans_empty.isHidden() and progress.isHidden()
    assert win._active_scan_timer.isActive()
    assert panel.active_scans.count() == 2

    disk.progress.emit("File signatures (40% ETA ~12 s)")
    qtbot.waitUntil(lambda: "40%" in panel.active_scans.item(1).text(), timeout=2500)
    assert panel.active_scans.item(1).text().startswith("Disk <sample>\n40%")
    assert "&lt;sample&gt;" in panel.active_scans.item(1).toolTip()
    assert panel.active_scans.sizeHintForRow(1) > panel.active_scans.fontMetrics().height()

    win.show_scan_progress()
    progress.pin_btn.click()
    progress.buttons.button(QDialogButtonBox.StandardButton.Close).click()
    assert not progress.isVisible() and panel.active_scans.isVisible()
    progress.end(memory, "cancelled")
    assert panel.active_scans.count() == 1
    progress.end(disk, "done")
    assert panel.active_scans_empty.isVisible() and panel.active_scans.isHidden()
    assert not win._active_scan_timer.isActive()
    win.show_scan_progress()
    assert progress.table.rowCount() == 2
