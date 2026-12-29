"""A follow-up runs only missing detectors and never moves to a different source."""
import os
from dataclasses import replace
from types import SimpleNamespace

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QSettings, QTimer
from PySide6.QtWidgets import QApplication, QMessageBox, QWidget

from analizator.gui import actions, jobs, runner, scan_supplement
from analizator.gui.app import MainWindow
from analizator.gui.i18n import tr
from analizator.gui.scan_options import ScanOptions, settings_key


@pytest.fixture
def window(qtbot, tmp_path, monkeypatch):
    prefs = tmp_path / "qt.ini"
    monkeypatch.setattr(actions, "settings", lambda: QSettings(str(prefs), QSettings.Format.IniFormat))
    target = jobs.Target(str(tmp_path / "image.E01"), 9, shadow=2)
    win = QWidget()
    qtbot.addWidget(win)
    win.case = SimpleNamespace(dir=tmp_path / "case.noindex")
    win.selected = target
    win.target = lambda: win.selected
    win.scanning = False
    win.examiner = "test"
    win.tz = None
    win.files = SimpleNamespace(session=object())
    win.started = []
    win.deep_search = lambda: None

    def start(job, callback, **_):
        win.scan_job = SimpleNamespace(job=job, output=[])
        win.started.append((win.scan_job, callback))
        return 0

    win.run_background = start
    win.run_scan = lambda *a, **k: MainWindow.run_scan(win, *a, **k)
    return win


@pytest.mark.parametrize("first_preliminary", [False, True])
def test_supplement_uses_only_missing_detectors_and_waits_to_continue(window, monkeypatch, first_preliminary):
    calls = []

    def yes(_window, missing):
        calls.append(missing)
        return True

    monkeypatch.setattr(scan_supplement, "ask", yes)
    done = []
    assert window.run_scan(["tcc", "macho", "cron"], "installed", "test.yar", "installed", then=done.append,
                           preliminary=first_preliminary) == 0
    original, finish = window.started.pop(0)
    original.output = ["fs_type=ntfs artifacts=7 errors=0 status=complete"]
    finish(0)
    assert calls == [["tcc", "macho", "cron"]]
    assert done == []
    second, finish_second = window.started.pop(0)
    assert second.job.scan_target == original.job.scan_target
    assert {"--hashdb", "--yara", "--clamav", "--rescan", "--preliminary"}.isdisjoint(second.job.args)
    disabled = {s.removeprefix("--no-") for s in second.job.args if s.startswith("--no-")}
    assert set(jobs.detector_help()) - disabled == {"tcc", "macho", "cron"}
    second.output = ["fs_type=ntfs artifacts=0 errors=0 status=complete"]
    finish_second(0)
    assert calls == [["tcc", "macho", "cron"]]
    assert done == [0]
    assert ScanOptions.load(settings_key(window.case.dir, window.target(), finished=True)) == ScanOptions(
        ("tcc", "macho", "cron"), "installed", "test.yar", "installed", first_preliminary)


@pytest.mark.parametrize("code,line", [
    (runner.CANCELLED, "fs_type=ntfs artifacts=0 errors=0 status=complete"),
    (1, "fs_type=ntfs artifacts=0 errors=0 status=complete"),
    (0, "fs_type=ntfs artifacts=0 errors=1 status=partial"),
    (0, "fs_type=ntfs artifacts=0 errors=0 status=partial"),
    (0, "not a scan summary"),
])
def test_never_offers_supplement_when_result_not_complete(window, monkeypatch, code, line):
    monkeypatch.setattr(scan_supplement, "ask", lambda *_: pytest.fail("unexpected follow-up"))
    done = []
    window.run_scan(["macho"], then=done.append)
    bg, finish = window.started.pop()
    bg.output = [line]
    finish(code)
    assert not window.started and done == [code]


@pytest.mark.parametrize("change_during_prompt", [False, True])
def test_decline_continues_and_scope_change_never_launches(window, monkeypatch, change_during_prompt):
    done = []

    def decide(_window, _names):
        if change_during_prompt:
            window.selected = replace(window.selected, shadow=3)
        return change_during_prompt

    monkeypatch.setattr(scan_supplement, "ask", decide)
    window.run_scan(["macho"], then=done.append)
    bg, finish = window.started.pop()
    bg.output = ["fs_type=ntfs artifacts=0 errors=0 status=complete"]
    finish(0)
    assert not window.started
    assert done == ([] if change_during_prompt else [0])


def test_cancelled_supplement_remembers_opts_but_does_not_change_last_full_scan(window, monkeypatch):
    monkeypatch.setattr(scan_supplement, "ask", lambda *_: True)
    window.run_scan(["macho"])
    original, finish = window.started.pop(0)
    original.output = ["fs_type=ntfs artifacts=7 errors=0 status=complete"]
    finish(0)
    _, finish_second = window.started.pop()
    finish_second(runner.CANCELLED)
    key = settings_key(window.case.dir, window.target())
    saved = ScanOptions.load(key)
    assert saved is not None and saved.supplement and not saved.preliminary
    assert "macho" not in saved.disabled and "tcc" in saved.disabled
    monkeypatch.setattr(scan_supplement, "ask", lambda *_: pytest.fail("reverse supplement"))
    window.run_scan(list(saved.disabled), supplement=saved.supplement)
    second, finish_second = window.started.pop()
    second.output = ["fs_type=ntfs artifacts=0 errors=0 status=complete"]
    finish_second(0)
    assert ScanOptions.load(key) is None


def test_prompt_displays_exact_detectors_and_defaults_to_no(window):
    def choose_no():
        dialog = QApplication.activeModalWidget()
        assert isinstance(dialog, QMessageBox)
        assert dialog.windowTitle() == tr("Supplementary scans")
        assert "macho" in dialog.informativeText()
        assert dialog.defaultButton().text() == tr("No")
        dialog.defaultButton().click()

    QTimer.singleShot(0, choose_no)
    assert not scan_supplement.ask(window, ["macho"])

@pytest.mark.parametrize("change_view", [False, True])
def test_nsrl_gui_reviews_saved_results_then_offers_deep(window, monkeypatch, change_view):
    from analizator.gui import app

    events = []
    token = "scan:" + "a" * 64

    def assistant():
        events.append("llm-dialog")
        if change_view:
            window.selected = replace(window.selected, shadow=3)

    monkeypatch.setattr(app, "ask_yes", lambda *_: True)
    window.assistant_dialog = assistant
    window.deep_search = lambda: events.append("deep-offer")
    window.run_scan([], "installed", then=lambda code: events.append(code), rescan=True)
    first, finish = window.started.pop(0)
    assert "--gui-nsrl-review" in first.job.args
    first.output = ["nsrl-review-ready: " + token]
    finish(0)
    assert events == ["llm-dialog"]
    if change_view:
        assert window.started == []
        return
    second, finish_second = window.started.pop(0)
    assert second.job.args[-2:] == ("--gui-nsrl-resume", token)
    assert "--rescan" not in second.job.args and second.job.scan_target == first.job.scan_target
    second.output = ["fs_type=ntfs artifacts=7 errors=0 status=complete"]
    finish_second(0)
    assert events == ["llm-dialog", 0, "deep-offer"]
