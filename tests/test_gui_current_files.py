import sys
import time
from pathlib import Path

import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
from PySide6.QtCore import QCoreApplication
from PySide6.QtWidgets import QApplication

from analizator.gui import jobs
from analizator.gui.app import MainWindow


@pytest.fixture(scope="module")
def qapp():
    return QApplication.instance() or QApplication([])

def _until(predicate):
    timeout = time.monotonic() + 8
    while not predicate() and time.monotonic() < timeout:
        QCoreApplication.processEvents()
        time.sleep(0.01)
    assert predicate()


def test_progress_button_opens_ephemeral_parallel_file_view(qapp, noindex_dir, monkeypatch):
    class StageJob(jobs.Job):
        def argv(self):
            src = Path(__file__).resolve().parents[1] / "src"
            code = """
import json, os, sys, time
sys.path.insert(0, sys.argv[1])
from analizator import scan_activity
prefix = os.environ[scan_activity.CHANNEL]
with scan_activity.open_gate(os.environ[scan_activity.GATE_ENV]) as gate:
    print("gate-ready", flush=True)
    while not gate[0]:
        time.sleep(0.01)
    generation = gate[0]
    def event(pid, engine, path):
        print(prefix + json.dumps({"lane": pid, "event": {"engine": engine,
              "path": path, "generation": generation}}), flush=True)
    event(1, "yara", "/file-A")
    event(1, "yara", "")
    event(2, "clamav", "/file-B")
    while gate[0]:
        time.sleep(0.01)
    event(2, "clamav", "/late-must-not-leak")
    print("gate-closed", flush=True)
    time.sleep(0.3)
    print("fs_type=raw artifacts=0 errors=0", flush=True)
"""
            return [sys.executable, "-c", code, str(src)]

    win = MainWindow()
    try:
        monkeypatch.setattr(win, "_error", lambda _: None)
        assert win.new_case(str(noindex_dir))
        win.run_background(StageJob("Scan example.dd", ("scan",)))
        job = win.scan_job
        captured = []
        job.current_file.connect(captured.append)
        _until(lambda: "gate-ready" in job.output)
        win.scan_status.progress_btn.click()
        dialog = win.scan_progress
        view = dialog.current_files
        assert dialog.isVisible() and not view.isVisible()
        assert job._activity_gate[0] == 0 and not captured
        dialog.current_files_btn.click()
        assert view.isVisible() and job._activity_gate[0] > 0
        _until(lambda: view.table.rowCount() == 2)
        assert {view.table.item(i, 3).text() for i in range(2)} == {"/file-A", "/file-B"}
        assert {view.table.item(i, 3).text(): view.table.item(i, 4).text() for i in range(2)} == {
            "/file-A": "Last checked file", "/file-B": "Scanning sample",
        }
        assert all(view.table.item(i, 5).text() for i in range(2))
        dialog.close()
        assert view.table.rowCount() == 0 and not view.isVisible()
        assert job._activity_gate[:] == b"\0"
        _until(lambda: "gate-closed" in job.output)
        _until(lambda: not job.running)
        assert len(captured) == 3
        assert not any("/late-must-not-leak" in line for line in job.output)
        assert job._activity_gate is None and job._activity_dir is None
    finally:
        if win.scan_job and win.scan_job.running:
            win.scan_job.cancel()
        win.close()


def test_last_sample_stays_readable_then_replaced_in_same_row(qapp, monkeypatch):
    from analizator.gui import current_files

    now = [100.0]
    monkeypatch.setattr(current_files, "monotonic", lambda: now[0])
    toggles = []
    view = current_files.CurrentFiles(None, toggles.append)
    view.show()
    try:
        def update(engine, path):
            view.update_file(1, "Scan", {"lane": 24, "event": {"engine": engine, "path": path}})

        update("signatures", "/<a>.bin")
        update("signatures", "")
        now[0] += 12
        view.refresh()
        assert view.table.rowCount() == 1
        assert view.table.item(0, 3).text() == "/<a>.bin"
        assert "&lt;a&gt;" in view.table.item(0, 3).toolTip()
        assert view.table.item(0, 5).text() == "0:12"

        update("yara", "/next.bin")
        update("signatures", "")  # stale end for another engine
        view.refresh()
        assert view.table.rowCount() == 1
        assert view.table.item(0, 3).text() == "/next.bin"
        assert view.table.item(0, 4).text() == "Scanning sample"
        assert view.table.item(0, 5).text() == "0:00"
    finally:
        view.close()
        assert view.table.rowCount() == 0
        assert toggles == [True, False]
