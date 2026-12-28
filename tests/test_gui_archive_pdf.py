"""Entrypoint and private-process tests for the archive inspection GUI."""
import json
import sys
from types import SimpleNamespace

import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
from PySide6.QtCore import QSignalBlocker, Qt, QTimer
from PySide6.QtWidgets import QApplication, QDialog, QLabel, QMenu, QPlainTextEdit

from analizator.gui import archive_pdf
from analizator.gui.app import MainWindow
from analizator.gui.archive_pdf import ArchiveMembers
from analizator.gui.i18n import tr
from analizator.gui.jobs import SECRET_VAR, Job, Unlock
from analizator.gui.model import Row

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


@pytest.mark.parametrize(("view", "extra"), [
    ("apfs-snapshot", ("--volume", "2", "--snapshot", "apfs-snapshot")),
    (("vss", 3), ("--shadow", "3")),
])
def test_image_tree_context_action_uses_exact_volume_and_private_unlock(qtbot, monkeypatch, tmp_path, view, extra):
    win = MainWindow()
    qtbot.addWidget(win)
    win.resize(1400, 800)
    win.central.setCurrentWidget(win.tabs)
    win.tabs.setCurrentWidget(win.files)
    win.show()
    image = str(tmp_path / "device.E01")
    path = "/home/some archive.ZIP"
    secret = "test-fixture-credential-not-for-argv"
    assert win.case is None
    win.image = image
    with QSignalBlocker(win.parts), QSignalBlocker(win.volume), QSignalBlocker(win.snapshot):
        win.parts.addItem("Second partition", 2)
        win.volume.setValue(2 if isinstance(view, str) else 0)
        win.snapshot.addItem("Snapshot", view)
        win.snapshot.setCurrentIndex(win.snapshot.count() - 1)
    win._session_recovery[2] = Unlock("recovery", secret, "authorized test")
    rows = [
        Row("archive.ZIP", path, "file", 250, "", "", 1),
        Row("ordinary.pdf", "/ordinary.pdf", "file", 250, "", "", 5),
        Row("deleted.zip", "/deleted.zip", "file", 250, "", "deleted", 2),
        Row("symlink.zip", "/symlink.zip", "symlink", 250, "", "symlink", 3),
        Row("folder.zip", "/folder.zip", "dir", 250, "", "", 4),
    ]
    session = SimpleNamespace(partition_index=2, tz=None, fs_type="ntfs", fs=object(), children=lambda _p: rows,
                              close=lambda: None)
    win.session = win.files.session = session
    win.files.analysis_ready = lambda: True
    win.files._populate(None, "/")
    jobs, reports, availability = [], [], []

    def select_member():
        dialog = win.findChild(ArchiveMembers)
        assert not any(check.isChecked() for check in dialog.engines.values())
        dialog.table.item(0, 0).setCheckState(Qt.CheckState.Checked)
        dialog.engines["yara"].setChecked(True)
        dialog.engines["clamav"].setChecked(True)
        qtbot.mouseClick(dialog.inspect, Qt.MouseButton.LeftButton)

    def run(_parent, job):
        jobs.append(job)
        if "--list" in job.args:
            QTimer.singleShot(0, select_member)
            return 0, json.dumps(_inventory())
        return 0, json.dumps({
            **_inventory("analysed"),
            "engines": {"yara": {"status": "complete", "checked": 1}, "clamav": {"status": "unavailable", "checked": 0}},
            "results": [{"index": 4, "name": "sample.pdf", "size": 20, "sha256": "c" * 64, "version": "1.7",
                         "objects": 1, "indicators": ["YARA: sample match"], "warnings": ["ClamAV not installed"]}],
        })

    def select_action():
        menu = QApplication.activePopupWidget()
        assert isinstance(menu, QMenu)
        action = next((a for a in menu.actions() if a.text() == tr("Inspect PDFs in this archive…")), None)
        availability.append(action is not None)
        menu.close()
        if action is not None:
            action.trigger()

    monkeypatch.setattr(archive_pdf, "_run_job", run)
    monkeypatch.setattr(archive_pdf, "_show_report", lambda _parent, report: reports.append(report))

    for i in range(len(rows)):
        item = win.files.tree.topLevelItem(i)
        pos = win.files.tree.visualItemRect(item).center()
        with QSignalBlocker(win.files.tree):
            QTimer.singleShot(0, select_action)
            win.files._context_menu(pos)

    expected = ("archive-pdf-image", image, "--partition", "2", *extra,
                "--recovery-key-env", SECRET_VAR, "--legal-basis", "authorized test", "--path", path)
    assert availability == [True, False, False, False, False]
    assert [job.args for job in jobs] == [(*expected, "--list"),
        (*expected, "--member", "4", "--expect-sha256", _DIGEST, "--yara", "--clamav")]
    assert all(job.env == {SECRET_VAR: secret} and job.writes is None and secret not in repr(job) for job in jobs)
    assert len(reports) == 1
    assert path in reports[0] and "YARA: sample match" in reports[0] and "ClamAV not installed" in reports[0]
    assert tr("{n} checked").format(n=1) in reports[0] and secret not in reports[0]
    assert not win.diagnostic_log.lines and not win.log.toPlainText()


def test_archived_disguised_file_alert_and_right_click_copy(qtbot, monkeypatch, tmp_path):
    win = MainWindow()
    qtbot.addWidget(win)
    monkeypatch.setattr(archive_pdf, "pick_open", lambda *_: str(tmp_path / "archive.zip"))
    entry = {"index": 2, "name": "CV.pdf/CV.pdf .cmd", "size": 20, "status": "ready", "name_truncated": False}
    inventory = {**_inventory(), "members": [entry]}
    jobs = []
    observed = {}

    def choose_copy():
        menu = QApplication.activePopupWidget()
        assert isinstance(menu, QMenu)
        action = next(a for a in menu.actions() if a.text() == tr("Copy SHA-256"))
        menu.close()
        action.trigger()

    def inside():
        dialog = win.findChild(ArchiveMembers)
        observed["alert"] = dialog.table.item(0, 4).text()
        item = dialog.table.item(0, 1)
        for _ in range(2):
            QTimer.singleShot(0, choose_copy)
            dialog._context_menu(dialog.table.visualItemRect(item).center())
        observed["digest"] = QApplication.clipboard().text()
        dialog.reject()

    def run(_parent, job):
        jobs.append(job.args)
        if "--list" in job.args:
            QTimer.singleShot(0, inside)
            return 0, json.dumps(inventory)
        return 0, json.dumps({**inventory, "results": [{**entry, "status": "hashed", "sha256": "a" * 64}]})

    monkeypatch.setattr(archive_pdf, "_run_job", run)
    archive_pdf.inspect(win)
    assert ".pdf" in observed["alert"] and ".cmd" in observed["alert"]
    assert observed["digest"] == "a" * 64
    assert len(jobs) == 2 and jobs[1][-4:] == ("--hash-member", "2", "--expect-sha256", _DIGEST)
