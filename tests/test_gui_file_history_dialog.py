"""Saved file history has no trustworthy process liveness after an abrupt stop."""
from contextlib import closing

import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
from PySide6.QtWidgets import QDialog, QPlainTextEdit, QWidget

from analizator.casedb import CaseDB
from analizator.contracts.types import FileEntry
from analizator.file_scan_history import Record, begin, finish, write
from analizator.gui import file_history_dialog, jobs
from analizator.gui.finding_menu import path_key
from analizator.gui.i18n import tr


def test_history_does_not_show_abruptly_stopped_attempt_as_running(qtbot, tmp_path, monkeypatch):
    file = FileEntry("/logs/System.evtx", 17, "file", 4096)
    target = jobs.Target("chall.001", partition=1)
    source = "2" * 64
    origin = {"path_key": path_key(target.image), "partition": 1, "volume": 0, "snapshot": None, "shadow": None}
    db_path = tmp_path / "case.db"
    with closing(CaseDB(str(db_path))) as case, case._db as db:
        for run in ("hard-stop", "normal-stop", "finished"):
            begin(db, run_id=run, source_id=source, job_key="same-job", detectors=["evtx"], origin=origin)
            write(db, run, [Record(file, "evtx", "evtx", "assigned")])
        # Fresh connection sees the last commit only, just as after a hard kill.
        finish(db, "normal-stop", "cancelled")
        write(db, "finished", [Record(file, detector="evtx", state="checked")])
        finish(db, "finished", "complete")
    before = {row["run_id"]: row["status"] for row in file_history_dialog.rows_for(tmp_path, target, file.path)}
    assert before == {"finished": "complete", "normal-stop": "cancelled", "hard-stop": "running"}

    texts: list[str] = []
    monkeypatch.setattr(QDialog, "exec", lambda dialog: texts.append(
        dialog.findChild(QPlainTextEdit).toPlainText()) or 0)
    win = QWidget()
    qtbot.addWidget(win)
    file_history_dialog.show(win, tmp_path, target, file.path)
    text, = texts
    assert (f"{tr('Run status')}: {tr('Scan end not confirmed')}" in text
            and f"{tr('Run status')}: running" not in text)
    assert f"{tr('Run status')}: {tr('Completed')}" in text
    assert f"{tr('Run status')}: {tr('cancelled')}" in text
    assert text.count(tr("Assigned, not confirmed")) == 2

    after = {row["run_id"]: row["status"] for row in file_history_dialog.rows_for(tmp_path, target, file.path)}
    assert before == after  # Viewing evidence history is always read-only.
