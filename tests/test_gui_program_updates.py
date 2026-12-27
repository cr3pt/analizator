import os
from pathlib import Path
from unittest.mock import Mock

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from analizator.cli import main
from analizator.gui import app, program_updates
from analizator.gui.program_updates import Candidate


@pytest.fixture(scope="module")
def qapp():
    return QApplication.instance() or QApplication([])


def test_updater_does_not_schedule_exit_or_installer_while_busy(qapp, tmp_path, monkeypatch):
    win = app.MainWindow()
    warning = Mock()
    monkeypatch.setattr(program_updates, "message", warning)
    launch = Mock()
    monkeypatch.setattr(program_updates.subprocess, "Popen", launch)
    win.program_updates.queued = Candidate(tmp_path, "a" * 40, "b" * 40)
    monkeypatch.setattr(win.program_updates, "idle", lambda: False)
    try:
        assert not win.program_updates.before_close()
        assert win.program_updates.queued is not None
        launch.assert_not_called()
        warning.assert_called_once()
    finally:
        win.program_updates.queued = None
        win.close()


def test_detached_handoff_holds_pipe_until_gui_exits(qapp, tmp_path, monkeypatch):
    win = app.MainWindow()
    launch = Mock()
    win.program_updates._restart = True
    win.program_updates.queued = Candidate(tmp_path, "a" * 40, "b" * 40)
    installed = Mock(checkout=tmp_path, prefix=tmp_path / "venv", base_python=Path("/fixture/python"))
    handoffs = []
    monkeypatch.setattr(program_updates, "_HANDOFFS", handoffs)
    monkeypatch.setattr(program_updates.program_update.Installation, "discover", Mock(return_value=installed))
    monkeypatch.setattr(program_updates.subprocess, "Popen", launch)
    try:
        assert win.program_updates.before_close()
        args = launch.call_args.args[0]
        assert args[1] == "-I" and "apply" in args and "--restart" in args
        assert launch.call_args.kwargs["stdin"] == program_updates.subprocess.PIPE
        assert handoffs == [launch.return_value]
        launch.return_value.stdin.close.assert_not_called()
    finally:
        win.close()


def test_restart_entrypoint_never_loads_evidence(tmp_path, monkeypatch):
    run = Mock(return_value=0)
    monkeypatch.setattr(app, "run", run)
    case = str(tmp_path / "case.noindex")
    assert main(["gui", "--case", case, "--saved-results"]) == 0
    run.assert_called_once_with(None, case, None, saved_results=True)
    assert main(["gui", "image.dd", "--case", case, "--saved-results"]) == 1
