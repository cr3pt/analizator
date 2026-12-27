import sys
from contextlib import closing

import pytest

from analizator.casedb import CaseDB
from analizator.contracts.types import Artifact
from analizator.interrupted_scan import history, page
from analizator.scan_resume import Checkpoint


@pytest.mark.parametrize("mode", ["keep", "discard", "retry", "retry-discard", "memory"])
def test_close_with_active_job(qtbot, monkeypatch, tmp_path, mode):
    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QDialog, QMessageBox

    from analizator.gui import app, jobs, runner
    from analizator.gui.i18n import tr

    monkeypatch.setattr(runner, "IN_PROCESS", True)
    case = tmp_path / "example.noindex"
    win = app.MainWindow()
    qtbot.addWidget(win)
    assert win.new_case(str(case))
    with closing(CaseDB(str(case / "case.db"))) as db:
        checkpoint = Checkpoint(db._db, "scan:example")
        checkpoint.stage(Artifact("m", "saved_hit", "/saved", data={"severity": "high"}))
        checkpoint.publish({"done": ["signatures"]})
    monkeypatch.setattr(runner, "IN_PROCESS", False)
    shown = []
    def select(choice, default):
        def dialog(box):
            assert box.defaultButton().text() == tr(default)
            button = next(b for b in box.buttons() if b.text() == tr(choice))
            QTimer.singleShot(0, button.click)
            return QDialog.exec(box)
        monkeypatch.setattr(QMessageBox, "exec", dialog)

    class SlowJob(jobs.Job):
        def argv(self):
            return [sys.executable, "-c",
                    "import os,sys,time,json;"
                    "row=['high','test_hit','/pending','','m','b'*32,'{}'];"
                    "prefix=os.environ.get('ANALIZATOR_SCAN_LIVE');"
                    "prefix and print(prefix+json.dumps(row),file=sys.stderr,flush=True);"
                    "time.sleep(30)"]

    win.show()
    memory = mode == "memory"
    assert win.run_background(SlowJob("Fixture", ("memory", "scan") if memory else ("scan",))) == 0
    bg = win.scan_job
    try:
        if memory:
            calls = []
            def question(_parent, _title, text):
                calls.append(text)
                return QMessageBox.StandardButton.Yes
            monkeypatch.setattr(QMessageBox, "question", question)
            assert win.close()
            assert calls == [tr("A scan is still running. Stop it and quit?")]
            assert not history(case)
        else:
            qtbot.waitUntil(lambda: win.live_hits.model.rowCount() == 1, timeout=8000)
            default = "Stop, keep previews and close"
            select("Don't close", default)
            assert not win.close()
            assert bg.running and win.live_hits.model.rowCount() == 1
            if mode.startswith("retry"):
                original = app.remember_interrupted
                def unavailable(*_args):
                    raise OSError("permission denied")
                monkeypatch.setattr(app, "remember_interrupted", unavailable)
                monkeypatch.setattr(win, "_error", shown.append)
                select(default, default)
                assert not win.close()
                assert not bg.running
                assert win.isVisible() and win.live_hits.model.rowCount() == 1
                assert shown and "permission denied" in shown[-1]
                assert not history(case)
                retry = "Retry saving and close"
                select("Don't close", retry)
                assert not win.close()
                assert win.live_hits.model.rowCount() == 1
                if mode == "retry":
                    select(retry, retry)
                    assert not win.close() and win.live_hits.model.rowCount() == 1
                    monkeypatch.setattr(app, "remember_interrupted", original)
                    select(retry, retry)
                else:
                    select("Discard previews and close", retry)
            else:
                select(default if mode == "keep" else "Stop, discard previews and close", default)
            assert win.close()
            runs = history(case)
            if mode in {"keep", "retry"}:
                assert len(runs) == 1
                assert [r["path"] for r in page(case, runs[0][0], alerts=True)] == ["/pending"]
            else:
                assert not runs
        assert bg.code == runner.CANCELLED
        with closing(CaseDB(str(case / "case.db"))) as db:
            assert db._db.execute("SELECT source_path FROM artifacts").fetchone()[0] == "/saved"
            assert Checkpoint(db._db, "scan:example").state == {"done": ["signatures"]}
    finally:
        if bg.running:
            bg.cancel()
