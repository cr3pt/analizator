import os
import sys
from threading import Event

import pytest

from analizator.contracts.types import Artifact
from analizator.parallel_scan_groups import run
from analizator.scan_live import CHANNEL, LiveHits, decode

PREFIX = "hits-" + "0" * 32 + ":"


def test_preview_is_opt_in_bounded_and_excludes_raw_data(monkeypatch, capsys):
    monkeypatch.delenv(CHANNEL, raising=False)
    art = Artifact("m", "match", "/" + "📄" * 800 + "\x1b", data={"severity": "high", "secret": "raw payload"})
    LiveHits().hit(art)
    assert not capsys.readouterr().err
    monkeypatch.setenv(CHANNEL, PREFIX)
    live = LiveHits()
    live.hit(art)
    live.rollback()
    lines = capsys.readouterr().err.splitlines()
    assert len(lines) == 2 and all(line.startswith(PREFIX) for line in lines)
    assert "raw payload" not in lines[0]
    row = decode(lines[0].removeprefix(PREFIX))
    assert isinstance(row, list) and row[:2] == ["high", "match"]
    assert len(row[2]) == 512 and row[2].endswith("…")
    assert decode(lines[1].removeprefix(PREFIX)) == "rollback"
    assert decode("[0,1,2,3]") is None
    assert decode("[" * 15000) is None


def test_parallel_preview_precedes_ordered_results():
    later_preview = Event()
    first, second = Artifact("a", "hit", "/first"), Artifact("b", "hit", "/second")
    shown, saved = [], []

    def preview(art):
        shown.append(art)
        if art == second:
            later_preview.set()

    def slow(emit, _progress):
        assert later_preview.wait(3)
        assert not saved
        emit(first)
        return []

    def fast(emit, _progress):
        emit(second)
        return []

    run([slow, fast], saved.append, lambda: lambda _: None, lambda _: None, preview=preview)
    assert shown == [second, first]
    assert saved == [first, second]


@pytest.mark.parametrize(("cancel", "preliminary"), [
    (None, False), ("Stop and keep previews", False), ("Stop and discard previews", False), (None, True),
])
def test_gui_displays_cli_hit_while_checkpoint_still_pending(qtbot, monkeypatch, tmp_path, cancel, preliminary):
    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QDialog, QMessageBox, QTableView

    from analizator import commands_fs, interrupted_scan
    from analizator.gui import jobs, runner
    from analizator.gui.app import MainWindow
    from analizator.gui.i18n import tr
    from analizator.gui.live_review_dialog import LiveReviewDialog
    from analizator.live_review import FOR_EXPORT, IMPORTANT, list_reviews

    monkeypatch.setattr(QMessageBox, "exec", lambda self: 0)
    image, gate = tmp_path / "source.dd", tmp_path / "resume"
    image.write_bytes(bytes(32768))
    case = tmp_path / "case.noindex"
    child = tmp_path / "fixture.py"
    child.write_text(
        """import sys
import time
from pathlib import Path
from analizator import commands_fs
from analizator.cli import main
from analizator.contracts.types import Artifact
from analizator.scan_priority import stage
from analizator.imageio.raw import RawImage
from analizator.partitions import scan

class Synthetic:
    fs_type = 'synthetic'
    def scan(self, names, emit, *args, **kwargs):
        emit(Artifact('detect.signatures', 'test_hit', '/one\\nspoof', data={'severity': 'high', 'rule': 'example'}))
        deadline = time.monotonic() + 15
        while not Path(sys.argv[1]).exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        assert Path(sys.argv[1]).exists(), 'GUI never released the scan'
        emit(Artifact('detect.signatures', 'test_hit', '/two', data={'severity': 'info'}))
        on_progress = kwargs['on_progress']
        phase = kwargs.get('priority', (None, b''))[0]
        on_progress({'phase': 'complete', 'name': stage(names[0], phase), 'warnings': []})
        return []
    def digests(self, *args, **kwargs):
        return []

commands_fs.open_evidence = lambda path, **kwargs: RawImage(path)
commands_fs.scan_partitions = lambda image, _sandbox: scan(image)
commands_fs.USE_WORKER = False
commands_fs.FS_FACTORY = lambda *_: Synthetic()
commands_fs.InProcessFs = lambda fs: fs
raise SystemExit(main(sys.argv[2:]))
""", encoding="utf-8")

    class FixtureJob(jobs.Job):
        def argv(self):
            return [sys.executable, "-I", str(child), os.fspath(gate), *self.args]

    disabled = [f"--no-{name}" for _, name in commands_fs.SCAN_DETECTORS if name != "signatures"]
    win = MainWindow()
    qtbot.addWidget(win)
    monkeypatch.setattr(runner, "IN_PROCESS", True)
    assert win.new_case(str(case))
    monkeypatch.setattr(runner, "IN_PROCESS", False)
    options = []
    if preliminary:
        from analizator.detect.hashlist import HashDB

        hash_db = tmp_path / "empty.db"
        HashDB(str(hash_db)).close()
        options = ["--hashdb", str(hash_db), "--preliminary"]
    args = ("scan", str(image), "--case", str(case), "--progress", *disabled, *options)
    assert win.run_background(FixtureJob("scan", args)) == 0
    bg = win.scan_job
    try:
        qtbot.waitUntil(lambda: win.live_hits.model.rowCount() == 1, timeout=8000)
        assert bg.running
        assert win.case.artifacts() == [] and win.artifacts.all_rows == []
        assert win.live_hits.model.rows[0]["path"] == r"/one\u000aspoof"
        alerts = win.live_hits.panels[1].findChild(QTableView)
        assert alerts.model().rowCount() == 1
        assert not win.live_hits.panels[0].isHidden()
        assert not win.scan_status.show_btn.isHidden()
        opened = []

        def show_review(self):
            opened.append(self)
            assert self.fields is not None
            self.body.setPlainText("Sprawdzić skrót")
            self.important.setChecked(True)
            self.for_export.setChecked(True)
            QTimer.singleShot(0, self.save.click)
            return dialog_show(self)

        dialog_show = LiveReviewDialog.show
        monkeypatch.setattr(LiveReviewDialog, "show", show_review)
        pane = win.live_hits.panels[0].findChild(QTableView)
        pane.doubleClicked.emit(pane.model().index(0, 0))
        assert opened
        qtbot.waitUntil(lambda: len(list_reviews(case)) == 1)
        assert win.live_hits.model.rows[0]["review"]
        assert not win.case.annotations(), "the draft is not attached until its artifact exists"

        if cancel:
            def select(text):
                def dialog(box):
                    button = next(b for b in box.buttons() if b.text() == tr(text))
                    assert box.defaultButton().text() == tr("Stop and keep previews")
                    QTimer.singleShot(0, button.click)
                    return QDialog.exec(box)
                monkeypatch.setattr(QMessageBox, "exec", dialog)

            select("Continue scanning")
            win.scan_status.cancel.click()
            assert bg.running
            select(cancel)
            win.scan_status.cancel.click()
        else:
            gate.touch()
        qtbot.waitUntil(lambda: not bg.running, timeout=8000)
        assert bg.code == (runner.CANCELLED if cancel else 0)
        assert win.live_hits.model.rowCount() == 0 and win.live_hits.panels[0].isHidden()
        assert len(win.artifacts.all_rows) == (0 if cancel else 2)
        assert len(win.ct.alerts.all_rows) == (0 if cancel else 1)
        assert not any("spoof" in line for line in bg.output)
        saved_runs = interrupted_scan.history(case)
        if cancel == "Stop and keep previews":
            assert len(saved_runs) == 1
            rows = interrupted_scan.page(case, saved_runs[0][0], alerts=True)
            assert len(rows) == 1 and rows[0]["path"] == r"/one\u000aspoof"
            assert win.open_case(str(case), load_evidence=False)
            win.show_interrupted(True)
            popup = next(w for w in win.findChildren(QDialog) if w.windowTitle() == tr("Interrupted scans…"))
            assert popup.findChild(QTableView).model().rowCount() == 1
            popup.close()
        else:
            assert not saved_runs
        if cancel:
            assert len(list_reviews(case)) == 1 and not win.case.annotations()
        else:
            assert not list_reviews(case)
            saved = next(r for r in win.artifacts.all_rows if "spoof" in r["path"])
            assert set(saved["tags"].split(", ")) == {IMPORTANT, FOR_EXPORT}
            by_target = win.case.tags_by_target()
            assert list(by_target) == [("artifact", str(saved["id"]))]
            assert any(row["text"] == "Sprawdzić skrót" for row in win.case.annotations())

    finally:
        if bg.running:
            bg.cancel()
