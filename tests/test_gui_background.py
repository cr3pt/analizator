# FILE: tests/test_gui_background.py
"""T-050: the scan runs in the background; the window, its Files tab and other jobs stay usable."""
import sys
import time

import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
from PySide6.QtCore import QCoreApplication, Qt, QTimer
from PySide6.QtGui import QPalette
from PySide6.QtWidgets import QApplication, QDialog, QMessageBox, QPlainTextEdit

from analizator import commands_fs
from analizator.gui import jobs, runner, theme
from analizator.gui.app import MainWindow
from analizator.gui.background import BackgroundJob
from tests.test_gui_flow import FakeFs
from tests.test_gui_theme import _contrast


@pytest.fixture(scope="module")
def qapp():
    return QApplication.instance() or QApplication([])


class Slow(jobs.Job):
    def argv(self):
        code = ("import sys, time\nfor i in range(3):\n    print(f'progress: step {i}', flush=True); "
                "time.sleep(0.3)\nprint('fs_type=raw artifacts=7 errors=0', flush=True)")
        return [sys.executable, "-c", code]


def wait(job, limit=20.0):
    end = time.monotonic() + limit
    while job.running and time.monotonic() < end:
        QCoreApplication.processEvents()
        time.sleep(0.02)


def test_background_job_reports_progress_and_code(qapp):
    job = BackgroundJob(None, Slow("slow", ()))
    seen: list[str] = []
    job.progress.connect(seen.append)
    job.start()
    assert job.running  # start returned at once
    wait(job)
    assert job.code == 0 and seen[0] == "step 0" and job.output == ["fs_type=raw artifacts=7 errors=0"]


def test_background_job_cancel(qapp):
    class Sleep(jobs.Job):
        def argv(self):
            return [sys.executable, "-c", "import time; time.sleep(60)"]

    job = BackgroundJob(None, Sleep("sleep", ()))
    job.start()
    QTimer.singleShot(300, job.cancel)
    wait(job)
    assert job.code == runner.CANCELLED


def test_window_browses_while_scan_runs(qapp, monkeypatch, tmp_path):
    monkeypatch.setattr(commands_fs, "FS_FACTORY", lambda img, part: FakeFs())
    monkeypatch.setattr(commands_fs, "USE_WORKER", False)
    shown: list[str] = []
    monkeypatch.setattr(QMessageBox, "exec", lambda self: shown.append(self.text()) or 0)
    img = tmp_path / "disk.dd"
    img.write_bytes(bytes(64 * 512))
    win = MainWindow()
    try:
        monkeypatch.setattr(runner, "IN_PROCESS", True)  # case and image set up in process
        win.new_case(str(tmp_path / "bg"))
        assert win.add_image(str(img))
        monkeypatch.setattr(runner, "IN_PROCESS", False)
        monkeypatch.setattr(jobs, "scan_job", lambda *a, **k: Slow("Scan disk.dd", ()))
        done: list[int] = []
        assert win.run_scan(["signatures"], then=done.append) == 0
        assert win.scanning and not win.actions_by_name["scan"].isEnabled()
        assert win.run_scan(["signatures"]) == 1 and "already running" in shown[-1]
        # the disk can be browsed meanwhile: partitions reopen, the tree fills
        win._partition_changed()
        assert win.files.tree.topLevelItemCount() == 2
        assert win.scan_status.isVisibleTo(win) and win.scan_status.cancel.isVisibleTo(win)
        wait(win.scan_job)
        assert done == [0] and not win.scanning and win.actions_by_name["scan"].isEnabled()
        assert "7 artifacts" in win.scan_status.text.text()
        assert "fs_type=raw artifacts=7" in win.log.toPlainText()
    finally:
        monkeypatch.setattr(runner, "IN_PROCESS", True)
        win.close()


def test_scan_status_opens_warnings_for_last_scan_only(qapp, monkeypatch, tmp_path):
    warnings = [
        "/$BadClus:$Bad: clamav skipped, size 244083322880 exceeds 104857600",
        "/$BadClus:$Bad: yara skipped, size 244083322880 exceeds 67108864",
        "/$BadClus:$Bad: skipped, size 244083322880 exceeds 268435456",
    ]

    class Report(jobs.Job):
        def argv(self):
            lines = ["fs_type=ntfs artifacts=7 errors=3 status=partial", "  logfile: 2",
                     *["warning: " + warning for warning in warnings]]
            output = "\n".join(lines)
            return [sys.executable, "-c", f"print({output!r})"]

    details = []

    def capture(dialog):
        body = dialog.findChild(QPlainTextEdit)
        assert body is not None and body.isReadOnly()
        details.append(body.toPlainText())
        return 0

    monkeypatch.setattr(QDialog, "exec", capture)
    win = MainWindow()
    try:
        assert win.new_case(str(tmp_path / "scan.noindex"))
        win.run_background(Report("Scan disk.dd", ("scan",)))
        wait(win.scan_job)
        assert win.scan_job.code == 0
        assert win.scan_status.show_btn.isVisibleTo(win)
        assert win.scan_status.errors_btn.isVisibleTo(win)
        assert "partial results: 7 artifacts, Warnings: 3" in win.scan_status.text.text()
        win.scan_status.errors_btn.click()
        assert details == ["\n".join(warnings)]
        assert "warning: " + warnings[0] in win.log.toPlainText()

        win.run_background(Slow("Scan disk.dd", ("scan",)))
        assert win.scan_status.errors_btn.isHidden()
        wait(win.scan_job)
        assert win.scan_status.errors_btn.isHidden()
        win.run_background(Report("Scan disk.dd", ("scan",)))
        wait(win.scan_job)
        assert win.scan_status.errors_btn.isVisibleTo(win)
        assert win.new_case(str(tmp_path / "other.noindex"))
        assert win.scan_status.errors_btn.isHidden()
    finally:
        win.close()


def test_failed_disk_scan_keeps_details_after_popup(qapp, monkeypatch, tmp_path):
    class Failure(jobs.Job):
        def argv(self):
            return [sys.executable, "-c",
                    "import os; prefix=os.environ['ANALIZATOR_SCAN_CHECKLIST']; "
                    '''print(prefix+'{"rows":[["open_source","active"]]}', flush=True); '''
                    "raise SystemExit('error: scan could not open the volume')"]

    win = MainWindow()
    popups = []
    details = []
    monkeypatch.setattr(win, "_error", popups.append)

    def capture(dialog):
        details.append(dialog.findChild(QPlainTextEdit).toPlainText())
        return 0

    monkeypatch.setattr(QDialog, "exec", capture)
    try:
        assert win.new_case(str(tmp_path / "failed.noindex"))
        win.run_background(Failure("Scan disk.dd", ("scan",)))
        wait(win.scan_job)
        assert win.scan_job.code == 1
        assert "error: scan could not open the volume" in popups[0]
        assert win.scan_status.show_btn.isHidden()
        assert win.scan_status.errors_btn.isVisibleTo(win)
        win.scan_status.errors_btn.click()
        assert details == ["error: scan could not open the volume"]
        win.show_scan_progress()
        dialog = win.scan_progress
        status = dialog.table.item(0, 1)
        assert status.text() == "failed"
        icon = status.icon().pixmap(8, 8).toImage().pixelColor(4, 4)
        stage = dialog.checklist.item(0)
        assert stage.text() == "!  Open evidence · Interrupted"
        assert stage.foreground().color() == icon and icon.red() > icon.blue()
    finally:
        win.close()


def test_scan_progress_window_can_close_and_reopen_while_scan_runs(qapp, noindex_dir):
    class Staged(jobs.Job):
        def argv(self):
            return [
                sys.executable, "-c",
                "import time; print('progress: preliminary: hash database and file types in one pass', flush=True); "
                "time.sleep(0.5); print('progress: 0 artifacts (hashes · 1 entries)', flush=True); "
                "print('progress: 0 artifacts (hashes · 2 entries)', flush=True); "
                "time.sleep(0.5); print('progress: preliminary: recognized files', flush=True); "
                "print('fs_type=raw artifacts=7 errors=2', flush=True)",
            ]

    win = MainWindow()
    try:
        assert win.new_case(str(noindex_dir))
        win.run_background(Staged("Scan disk.dd", ("scan", "--hashdb", "installed")))
        assert win.scan_job.running
        win.scan_status.progress_btn.click()
        QCoreApplication.processEvents()
        dialog = win.scan_progress
        assert dialog.isVisible() and not dialog.isModal()
        dialog.close()
        assert not dialog.isVisible() and win.scan_job.running
        deadline = time.monotonic() + 10
        while win.scan_job.running and not dialog._history[0].stages and time.monotonic() < deadline:
            QCoreApplication.processEvents()
            time.sleep(0.01)
        view = next(a.menu() for a in win.menuBar().actions() if a.text() == "&View")
        next(a for a in view.actions() if a.text() == "Scan progress").trigger()
        QCoreApplication.processEvents()
        assert dialog.isVisible()
        assert dialog.table.item(0, 0).text() == "Scan disk.dd"
        assert "hash database" in dialog.steps.toPlainText()
        dialog.close()
        wait(win.scan_job)
        assert win.scan_job.code == 0
        win.show_scan_progress()
        assert dialog.table.item(0, 1).text() == "partial results"
        assert "7 artifacts" in dialog.summary.text()
        assert dialog.steps.toPlainText().count("preliminary: hash database and file types in one pass · 2") == 1
        assert "in one pass · 1" not in dialog.steps.toPlainText()
        assert "recognized files" in dialog.steps.toPlainText()
        assert dialog.bar.isHidden()

        win.run_background(Slow("Scan second.dd", ("scan",)))
        wait(win.scan_job)
        assert dialog.table.rowCount() == 2
        assert dialog.table.item(0, 1).text() == "done"
        assert dialog.table.item(1, 0).text() == "Scan disk.dd"
        dialog.table.selectRow(1)
        assert "partial results" in dialog.summary.text()
    finally:
        win.close()


@pytest.mark.parametrize("dark", [False, True])
def test_checklist_marks_only_completed_steps_and_survives_window_close(qapp, noindex_dir, dark):
    class StageJob(jobs.Job):
        def argv(self):
            return [
                sys.executable, "-c",
                "import os,time; prefix=os.environ['ANALIZATOR_SCAN_CHECKLIST']; "
                """print(prefix+'{"rows":[["signatures","done"],["clamav","active"],["yara","pending"]]}',flush=True); """
                """print(prefix+'{"name":"clamav","state":"active","process_slots":8}',flush=True); """
                """print('steps-'+'0'*32+':{"name":"yara","state":"done"}',flush=True); """
                "time.sleep(30)",
            ]

    win = MainWindow()
    try:
        assert win.new_case(str(noindex_dir))
        win.run_background(StageJob("Scan example.dd", ("scan",)))
        dialog = win.scan_progress
        dialog.setPalette(theme.palette(dark))
        win.show_scan_progress()
        deadline = time.monotonic() + 8
        while not dialog._history[0].process_slots and time.monotonic() < deadline:
            QCoreApplication.processEvents()
            time.sleep(0.01)
        dialog._refresh()
        assert [dialog.checklist.item(i).text()[0] for i in range(dialog.checklist.count())] == ["✓", "▶", "○"]
        assert "pool: up to 8 processes" in dialog.checklist.item(1).text()
        assert "process" not in dialog.checklist.item(0).text()
        win.scan_job.checklist.emit({"name": "clamav", "walked": 123, "candidates": 0, "enumerating": True})
        dialog._refresh()
        assert "Entries visited: 123" in dialog.checklist.item(1).text()
        assert "candidates: 0" in dialog.checklist.item(1).text()
        win.scan_job.checklist.emit({"lane": 1, "waiting": True, "name": "clamav"})
        dialog._refresh()
        reason = "waiting for space in the results queue"
        assert reason in dialog.checklist.item(1).text()
        assert reason not in dialog.checklist.item(2).text()
        win.scan_job.checklist.emit({"lane": 1, "waiting": False})
        dialog._refresh()
        assert reason not in dialog.checklist.item(1).text()
        completed, active, waiting = (dialog.checklist.item(i).foreground() for i in range(3))
        assert completed.color().blue() > completed.color().green()
        assert active.color().green() > active.color().blue()
        assert waiting.style() == Qt.BrushStyle.NoBrush
        pal = dialog.checklist.palette()
        for brush in (completed, active):
            for role in (QPalette.ColorRole.Base, QPalette.ColorRole.AlternateBase):
                assert _contrast(brush.color(), pal.color(role)) >= 4.5
        dialog.setPalette(theme.palette(not dark))
        QCoreApplication.processEvents()
        assert dialog.checklist.item(0).foreground().color() != completed.color()

        dialog.close()
        assert win.scan_job.running
        win.scan_job.cancel()
        wait(win.scan_job)
        win.show_scan_progress()
        assert [dialog.checklist.item(i).text()[0] for i in range(dialog.checklist.count())] == ["✓", "!", "○"]
        assert "Not run" in dialog.checklist.item(2).text()
        assert "processes" not in dialog.checklist.item(1).text()
        assert dialog.checklist.item(1).foreground().style() == Qt.BrushStyle.NoBrush
    finally:
        win.close()


def test_scan_health_reports_stall_but_does_not_stop_and_recovers(qapp):
    from analizator.gui.background import ScanStatus
    from analizator.gui.scan_progress import ScanProgressWindow

    job = BackgroundJob(None, Slow("Scan test.dd", ("scan",)))
    window, status = ScanProgressWindow(None), ScanStatus()
    now = [0.0]
    job.health.clock = lambda: now[0]
    job.health.last_work = 0.0
    window.track(job)
    status.watch(job)
    window.open_window()
    try:
        job.progress.emit("2 artifacts (signatures · 7 entries 10% ETA ~20 s) | IPC 9 MB/s")
        now[0] = 130
        job.health.cpu = 0.0
        job.progress.emit("2 artifacts (signatures · 7 entries 11% ETA ~5 s) | IPC 0 MB/s")
        job.checklist.emit({"lane": 1, "waiting": True})
        window._refresh()
        assert "No scan progress" in status.text.text()
        assert "Possible stall" in window.health_status.text()
        assert "space in the results queue: 1" in window.health_status.text()
        assert window.metrics.text() == "" and window.bar.maximum() == 0
        assert job.running

        job.health.cpu = 1.0
        window._refresh()
        assert "Processes use CPU" in window.health_status.text()

        job.checklist.emit({"work": True})
        job.checklist.emit({"lane": 1, "waiting": False})
        job.progress.emit("3 artifacts (signatures · 8 entries 12% ETA ~20 s) | IPC 3 MB/s")
        window._refresh()
        assert "No scan progress" not in status.text.text()
        assert window.metrics.text() == "IPC 3 MB/s"
        assert window.bar.maximum() == 100
        assert "in order" not in window.health_status.text()
    finally:
        window.end(job, "done")
        assert window.health_status.isHidden()
        window.close()
        status.close()


def test_macos_sleep_option_applies_to_running_scan_and_releases(qapp, noindex_dir, tmp_path, monkeypatch):
    from PySide6.QtCore import QSettings

    from analizator.gui import actions, scan_awake

    events = []
    prefs = QSettings(str(tmp_path / "prefs.ini"), QSettings.Format.IniFormat)
    monkeypatch.setattr(actions, "settings", lambda: prefs)
    monkeypatch.setattr(scan_awake, "supported", lambda: True)

    def acquire():
        events.append("acquired")
        return lambda: events.append("released")

    monkeypatch.setattr(scan_awake, "_acquire", acquire)

    class Sleep(jobs.Job):
        def argv(self):
            return [sys.executable, "-c", "import time; time.sleep(20)"]

    win = MainWindow()
    try:
        assert win.new_case(str(noindex_dir))
        analysis = next(a.menu() for a in win.menuBar().actions() if a.text() == "&Analysis")
        keep = next(a for a in analysis.actions() if a.text() == "Prevent automatic sleep during scans")
        assert not keep.isChecked()
        win.run_background(Sleep("Scan test", ("scan",)))
        job = win.scan_job
        assert job.proc.waitForStarted(2000)
        assert events == []
        keep.trigger()
        assert prefs.value(scan_awake.SETTING, False, type=bool)
        assert events == ["acquired"]
        win.show_scan_progress()
        win.scan_progress.close()
        assert events == ["acquired"]
        keep.trigger()
        assert events == ["acquired", "released"]
        keep.trigger()
        job.cancel()
        assert not job.running and events == ["acquired", "released"] * 2

        # A saved choice applies as soon as the next memory scan starts.
        win.run_background(Slow("Scan memory test", ("memory", "scan")))
        wait(win.scan_job)
        assert events == ["acquired", "released"] * 3
    finally:
        if win.scan_job is not None and win.scan_job.running:
            win.scan_job.cancel()
        win.close()


def test_sleep_assertion_failure_leaves_scan_running(qapp, monkeypatch):
    from analizator.gui import scan_awake

    def fail():
        raise OSError("test")

    monkeypatch.setattr(scan_awake, "supported", lambda: True)
    monkeypatch.setattr(scan_awake, "_acquire", fail)
    job = BackgroundJob(None, Slow("Scan test", ("scan",)))
    seen = []
    job.awake_warning.connect(seen.append)
    job.keep_awake(True)
    job.start()
    assert job.proc.waitForStarted(2000)
    assert job.running
    assert seen == ["Could not prevent sleep. The scan is still running."]
    wait(job)
    assert job.code == 0


def test_reopening_progress_selects_evtx_started_while_window_was_closed(qapp, noindex_dir, monkeypatch):
    win = MainWindow()
    try:
        # Keep the real MainWindow/BackgroundJob wiring and drive the process
        # signals deterministically without depending on storage or EVTX speed.
        monkeypatch.setattr(BackgroundJob, "start", lambda _job: None)
        monkeypatch.setattr(win, "_choose_scan_previews", lambda **_kwargs: False)
        monkeypatch.setattr(BackgroundJob, "cancel", lambda job: job._done(runner.CANCELLED))
        assert win.new_case(str(noindex_dir))
        win.run_background(jobs.Job("Scan chall.001", ("scan",)))
        full = win.scan_job
        full.checklist.emit({"rows": [["signatures", "active"], ["evtx", "pending"]]})
        win.show_scan_progress()
        dialog = win.scan_progress
        assert dialog.table.currentRow() == 0
        win.cancel_background()
        assert full.code == runner.CANCELLED
        dialog.close()

        win.run_background(jobs.Job("Scan chall.001", ("scan", "--no-signatures")))
        evtx = win.scan_job
        evtx.checklist.emit({"rows": [["evtx", "active"], ["finalize", "pending"]]})
        evtx.progress.emit("11493 artifacts (evtx · 126 entries)")
        assert "evtx · 126 entries" in win.scan_status.text.text()

        # The View menu must also select the new scan on first reopening.
        view = next(a.menu() for a in win.menuBar().actions() if a.text() == "&View")
        next(a for a in view.actions() if a.text() == "Scan progress").trigger()
        assert dialog.table.rowCount() == 2 and dialog.table.currentRow() == 0
        assert dialog.table.item(0, 1).text() == "Running"
        assert dialog.table.item(1, 1).text() == "cancelled"
        assert "evtx · 126 entries" in dialog.summary.text()
        assert any("EVTX · Running" in dialog.checklist.item(i).text() for i in range(dialog.checklist.count()))

        dialog.table.selectRow(1)
        assert dialog.summary.text() == "cancelled"
        win.scan_status.progress_btn.click()
        assert dialog.table.currentRow() == 0 and "evtx · 126 entries" in dialog.summary.text()
        assert evtx.running
        win.cancel_background()
    finally:
        win.close()
