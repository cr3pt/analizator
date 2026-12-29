"""Restoring an interrupted GUI scan does not persist credentials or select another target."""
import os
from dataclasses import replace
from types import SimpleNamespace

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QWidget

from analizator.gui import actions, jobs, runner
from analizator.gui.app import MainWindow
from analizator.gui.scan_dialog import ScanDialog
from analizator.gui.scan_options import ScanOptions, settings_key


def test_scan_restores_previous_options_on_same_target(qapp, tmp_path, monkeypatch):
    prefs = tmp_path / "qt.ini"
    monkeypatch.setattr(actions, "settings", lambda: QSettings(str(prefs), QSettings.Format.IniFormat))
    target = jobs.Target(str(tmp_path / "disk.E01"), 9, unlock=jobs.Unlock("recovery", "sensitive", "test"))
    case = tmp_path / "case.noindex"
    callbacks = []

    def start(job, callback, **_):
        assert "--preliminary" in job.args
        assert "--no-signatures" in job.args
        assert "--clamav" not in job.args
        callbacks.append(callback)
        return 0

    win = QWidget()
    win.case = SimpleNamespace(dir=case)
    win.target = lambda: target
    win.scanning = False
    win.examiner = "test"
    win.tz = None
    win.files = SimpleNamespace(session=None)
    win.run_background = start
    win.run_scan = lambda *a, **k: MainWindow.run_scan(win, *a, **k)
    assert win.run_scan(["signatures"], "installed", "custom.yar", None, preliminary=True) == 0
    callbacks.pop()(runner.CANCELLED)
    key = settings_key(case, target)
    assert "sensitive" not in prefs.read_text()
    assert ScanOptions.load(settings_key(case, replace(target, partition=7))) is None
    assert ScanOptions.load(settings_key(case, replace(target, shadow=2))) is None

    def choose(dialog):
        assert dialog.disabled() == ["signatures"]
        assert dialog.hashdb_path() == "installed"
        assert dialog.yara_path() == "custom.yar"
        assert dialog.clamav_db() is None
        assert dialog.preliminary_mode()
        return True

    monkeypatch.setattr(ScanDialog, "exec", choose)
    MainWindow.scan(win)
    assert ScanOptions.load(key) is not None
    callbacks.pop()(0)
    assert ScanOptions.load(key) is None
    assert ScanOptions.load(settings_key(case, target, finished=True)) is not None
    assert ScanOptions.load(settings_key(case, replace(target, partition=7), finished=True)) is None
    MainWindow.scan(win)
    assert ScanOptions.load(key) is not None
    callbacks.pop()(runner.CANCELLED)

def test_nsrl_deferral_is_on_by_default_and_opt_out_round_trips(qapp, tmp_path, monkeypatch):
    prefs = tmp_path / "qt.ini"
    monkeypatch.setattr(actions, "settings", lambda: QSettings(str(prefs), QSettings.Format.IniFormat))
    dialog = ScanDialog(None, str(tmp_path / "image.raw"))
    dialog.hashdb.setText("installed")
    assert dialog.defer_known.isChecked()
    assert not dialog.current_options().hashdb_last
    dialog.defer_known.setChecked(False)
    options = dialog.current_options()
    assert options.hashdb_last
    options.remember("scan-options")
    assert ScanOptions.load("scan-options") == options
    target = jobs.Target("source.raw")
    job = jobs.scan_job("case.noindex", target, [], hashdb="installed", hashdb_last=options.hashdb_last)
    assert "--hashdb-last" in job.args
    dialog.preliminary.setChecked(True)
    assert dialog.defer_known.isChecked() and not dialog.current_options().hashdb_last
    dialog.close()
