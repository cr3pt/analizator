# FILE: tests/test_gui_flow.py
"""Offscreen GUI workflow (T-040b): new case, add image, partition, scan, artifacts, job runner."""
import os
import sys

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication, QDialog, QMessageBox

from analizator import commands_fs
from analizator.contracts.types import FileEntry
from analizator.gui import jobs, runner
from analizator.gui.app import MainWindow
from analizator.gui.scan_dialog import ScanDialog

pytestmark = pytest.mark.integration
NS = 1_000_000_000
TREE = {"/Library": ("dir", b""), "/Library/LaunchAgents": ("dir", b""),
        "/Library/LaunchAgents/evil.plist": ("file", b"<plist/>"), "/note.txt": ("file", b"hello")}


class FakeFs:
    fs_type = "fake"

    def walk(self, path="/"):
        base = path.rstrip("/")
        kids = sorted(x for x in TREE if x.rsplit("/", 1)[0] == base)
        for p in kids:
            yield FileEntry(p, 1, TREE[p][0], len(TREE[p][1]), True, mtime_ns=3 * NS)
        for p in kids:
            if TREE[p][0] == "dir":
                yield from self.walk(p)

    def read(self, path, offset, size):
        return TREE[path][1][offset : offset + size]

    def stat(self, path):
        return FileEntry(path, 1, TREE[path][0], len(TREE[path][1]), True)

    def xattrs(self, path):
        return {}


@pytest.fixture(scope="module")
def qapp():
    return QApplication.instance() or QApplication([])


@pytest.fixture
def fake(monkeypatch, tmp_path):
    monkeypatch.setattr(commands_fs, "FS_FACTORY", lambda img, part: FakeFs())
    monkeypatch.setattr(commands_fs, "USE_WORKER", False)
    monkeypatch.setattr(runner, "IN_PROCESS", True)
    shown: list[str] = []
    monkeypatch.setattr(QMessageBox, "exec", lambda self: shown.append(self.text()) or 0)
    img = tmp_path / "disk.dd"
    img.write_bytes(bytes(64 * 512))
    return str(img), shown


def test_new_case_add_image_scan_without_terminal(qapp, fake, tmp_path):
    img, shown = fake
    win = MainWindow()
    try:
        assert not win.actions_by_name["add"].isEnabled() and not win.actions_by_name["scan"].isEnabled()
        assert win.new_case(str(tmp_path / "sprawa"))
        assert win.case is not None and win.case.name == "sprawa.noindex"
        assert win.add_image(img)
        assert win.evidence.count() == 1 and win.image == img
        assert win.parts.currentText() == "whole image" and win.files.tree.topLevelItemCount() == 2
        assert win.actions_by_name["scan"].isEnabled()
        assert win.run_scan(["signatures"]) == 0
        rows = win.artifacts.model.rows
        assert rows and rows[0]["module"] == "detect.launchd"
        assert win.tabs.currentWidget() is win.artifacts
        log = win.log.toPlainText()
        assert "$ analizator hash --case" in log and "--no-signatures" in log and "exit 0" in log
        win.artifacts.filter.setText("zzz-nothing")
        win.artifacts._apply()
        assert win.artifacts.model.rowCount() == 0 and win.artifacts.count.text().startswith("0 /")
        assert not shown
    finally:
        win.close()


def test_open_existing_case_and_errors(qapp, fake, tmp_path):
    img, shown = fake
    win = MainWindow()
    try:
        assert not win.open_case(str(tmp_path / "nothing"))
        assert shown and "no case database" in shown[-1]
        win.new_case(str(tmp_path / "c"))
        win.add_image(img)
        other = MainWindow(case=str(tmp_path / "c.noindex"))
        assert other.evidence.count() == 1 and other.image == img
        other.close()
        assert win.run_scan(list(jobs.detector_help())) == 1  # nothing enabled: refused before running
        assert "no detectors" in shown[-1]
    finally:
        win.close()


def test_failed_job_keeps_dialog_open(qapp, fake, tmp_path, monkeypatch):
    opened = []
    monkeypatch.setattr(QDialog, "exec", lambda self: opened.append(self) or 0)
    code, out = runner.run_job(None, jobs.hash_job(str(tmp_path / "c.noindex"), str(tmp_path / "missing.dd")))
    assert code == 1 and opened and any("error" in x for x in out)
    assert "failed (exit 1)" in opened[0].label.text()


def test_scan_dialog_toggles(qapp):
    dlg = ScanDialog(None, "x")
    assert dlg.disabled() == [] and dlg.hashdb_path() is None
    dlg.set_all(False)
    assert dlg.disabled() == list(jobs.detector_help())
    dlg.boxes["tcc"].setChecked(True)
    dlg.yara.setText(" r.yar ")
    assert "tcc" not in dlg.disabled() and dlg.yara_path() == "r.yar"
    assert "TCC" in dlg.boxes["tcc"].toolTip()


def test_real_child_process_and_cancel(qapp, tmp_path):
    img = tmp_path / "d.dd"
    img.write_bytes(b"abc" * 1000)
    code, out = runner.run_job(None, jobs.hash_job(str(tmp_path / "k.noindex"), str(img)))
    assert code == 0, out
    assert any(line.startswith("sha256") for line in out)

    class Sleep(jobs.Job):
        def argv(self):
            return [sys.executable, "-c", "import time; print('started', flush=True); time.sleep(60)"]

    dlg = runner.JobDialog(None, Sleep("sleep", ()))
    QTimer.singleShot(500, dlg._cancel)
    assert dlg.run() == runner.CANCELLED
