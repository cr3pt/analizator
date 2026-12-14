# FILE: tests/test_gui_background.py
"""T-050: the scan runs in the background; the window, its Files tab and other jobs stay usable."""
import sys
import time

import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
from PySide6.QtCore import QCoreApplication, QTimer
from PySide6.QtWidgets import QApplication, QMessageBox

from analizator import commands_fs
from analizator.gui import jobs, runner
from analizator.gui.app import MainWindow
from analizator.gui.background import BackgroundJob
from tests.test_gui_flow import FakeFs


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
