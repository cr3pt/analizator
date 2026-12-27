"""Entrypoint and private-process tests for the archive inspection GUI."""
import json
import sys

import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import QDialog, QLabel, QPlainTextEdit

from analizator.gui import archive_pdf
from analizator.gui.app import MainWindow
from analizator.gui.archive_pdf import ArchiveMembers
from analizator.gui.jobs import Job

_DIGEST = "b" * 64


def _inventory(first="ready"):
    return {"archive_sha256": _DIGEST, "format": "zip", "status": "ok", "warnings": [],
            "members": [{"index": 4, "name": "\x1b<a href='https://invalid.example'>hostile.pdf</a>",
                         "size": 20, "status": first},
                        {"index": 7, "name": "encrypted.pdf", "size": 5, "status": "encrypted"}]}


def test_analysis_menu_selects_member_and_shows_plain_report(qtbot, monkeypatch, tmp_path):
    win = MainWindow()
    qtbot.addWidget(win)
    selected_path = tmp_path / "test archive.zip"
    monkeypatch.setattr(archive_pdf, "pick_open", lambda *_args: str(selected_path))
    jobs, observations = [], {}

    def select_member():
        dialog = win.findChild(ArchiveMembers)
        observations["initial_disabled"] = not dialog.inspect.isEnabled()
        observations["locked_disabled"] = not dialog.table.item(1, 0).flags()
        observations["displayed_entry"] = dialog.table.item(0, 1).text()
        dialog.table.item(0, 0).setCheckState(Qt.CheckState.Checked)
        observations["inspect_enabled"] = dialog.inspect.isEnabled()
        qtbot.mouseClick(dialog.inspect, Qt.MouseButton.LeftButton)

    def close_results():
        dialog = next(d for d in win.findChildren(QDialog) if d.isVisible())
        content = dialog.findChild(QPlainTextEdit)
        observations["report"] = content.toPlainText()
        observations["read_only"] = content.isReadOnly()
        observations["plain_labels"] = all(
            lbl.textFormat() == Qt.TextFormat.PlainText for lbl in dialog.findChildren(QLabel))
        dialog.reject()

    def run(_parent, job):
        jobs.append(job)
        if "--list" in job.args:
            QTimer.singleShot(0, select_member)
            return 0, json.dumps(_inventory())
        QTimer.singleShot(0, close_results)
        return 0, json.dumps({**_inventory("analysed"),
                              "results": [{"index": 4, "name": "hostile.pdf", "size": 20,
                                           "sha256": "c" * 64, "version": "1.7", "objects": 1,
                                           "indicators": ["<a href='https://invalid.example'>JS</a>"],
                                           "warnings": []}]})

    monkeypatch.setattr(archive_pdf, "_run_job", run)
    win.actions_by_name["archive_pdf"].trigger()
    assert [job.args for job in jobs] == [
        ("archive-pdf", str(selected_path), "--list"),
        ("archive-pdf", str(selected_path), "--member", "4", "--expect-sha256", _DIGEST),
    ]
    assert all(not job.env and job.writes is None for job in jobs)
    assert observations["initial_disabled"] and observations["locked_disabled"] and observations["inspect_enabled"]
    assert observations["displayed_entry"].startswith(r"\u001b<a href=")
    assert observations["read_only"] and observations["plain_labels"]
    assert "<a href='https://invalid.example'>JS</a>" in observations["report"]
    assert "c" * 64 in observations["report"]
    assert not win.diagnostic_log.lines
    assert win.log.toPlainText() == ""


def test_reject_changed_archive_after_selection(qtbot, monkeypatch, tmp_path):
    win = MainWindow()
    qtbot.addWidget(win)
    errors = []
    monkeypatch.setattr(archive_pdf, "pick_open", lambda *_args: str(tmp_path / "test.zip"))
    monkeypatch.setattr(archive_pdf, "message", lambda _parent, text: errors.append(text))
    monkeypatch.setattr(archive_pdf.ArchiveMembers, "exec", lambda _dialog: 1)
    monkeypatch.setattr(archive_pdf.ArchiveMembers, "selected", lambda _dialog: [4])
    values = iter((_inventory(), {**_inventory(), "archive_sha256": "d" * 64, "results": []}))
    monkeypatch.setattr(archive_pdf, "_run_job", lambda *_args: (0, json.dumps(next(values))))
    monkeypatch.setattr(archive_pdf, "_show_report", lambda *_args: pytest.fail("unbound report was shown"))
    archive_pdf.inspect(win)
    assert len(errors) == 1


def test_private_runner_does_not_log_child_output(qtbot):
    class PythonJob(Job):
        def argv(self):
            return [sys.executable, "-I", "-c",
                    "import sys; print('{\"sample\":1}'); print('private stderr', file=sys.stderr)"]

    win = MainWindow()
    qtbot.addWidget(win)
    status, stdout = archive_pdf._run_job(win, PythonJob("private inspection test", ("archive-pdf",)))
    assert status == 0
    assert json.loads(stdout) == {"sample": 1}
    assert win.log.toPlainText() == "" and not win.diagnostic_log.lines
