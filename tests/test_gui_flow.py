# FILE: tests/test_gui_flow.py
"""Offscreen GUI workflow (T-040b): new case, add image, partition, scan, artifacts, job runner."""
import os
import sys

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication, QDialog, QLineEdit, QMessageBox

from analizator import commands_fs
from analizator.contracts.types import FileEntry
from analizator.gui import jobs, runner
from analizator.gui.app import MainWindow
from analizator.gui.scan_dialog import ScanDialog

pytestmark = pytest.mark.integration
NS = 1_000_000_000
TREE = {"/Library": ("dir", b""), "/Library/LaunchAgents": ("dir", b""),
        "/Library/LaunchAgents/evil.plist": ("file", b"<plist/>"), "/note.txt": ("file", b"hello")}
MTIMES: dict[str, int] = {}  # per-path mtime overrides (default 3 s)


class FakeFs:
    fs_type = "fake"

    def walk(self, path="/"):
        base = path.rstrip("/")
        kids = sorted(x for x in TREE if x.rsplit("/", 1)[0] == base)
        for p in kids:
            yield FileEntry(p, 1, TREE[p][0], len(TREE[p][1]), True, mtime_ns=MTIMES.get(p, 3 * NS))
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
    from analizator import commands, hashing, partitions
    from analizator.gui import model
    from analizator.imageio.raw import RawImage

    monkeypatch.setattr(commands_fs, "FS_FACTORY", lambda img, part: FakeFs())
    monkeypatch.setattr(commands_fs, "USE_WORKER", False)
    monkeypatch.setattr(runner, "IN_PROCESS", True)
    shown: list[str] = []
    monkeypatch.setattr(QMessageBox, "exec", lambda self: shown.append(self.text()) or 0)
    img = tmp_path / "disk.dd"
    img.write_bytes(bytes(64 * 512))
    # Use the synthetic image backend only for this fixture, including the GUI hash job.
    for module in (commands, commands_fs, model):
        monkeypatch.setattr(module, "open_evidence", lambda path, **kwargs: RawImage(path))
    monkeypatch.setattr(commands, "media_digests", lambda image, progress=None: hashing.hash_image(image, progress=progress))
    for module in (commands_fs, model):
        monkeypatch.setattr(module, "scan_partitions", lambda image, *args: partitions.scan(image))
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
        assert win.tabs.currentWidget() is win.files  # the scan does not take the user away from browsing
        assert win.scan_status.show_btn.isVisibleTo(win) and "artifacts" in win.scan_status.text.text()
        win.scan_status.show_btn.click()
        assert win.tabs.currentWidget() is win.artifacts
        log = win.log.toPlainText()
        assert "$ analizator hash --case" in log and "--no-signatures" in log and "exit 0" in log
        win.artifacts.filter.setText("zzz-nothing")
        win.artifacts.apply()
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
        assert other.evidence.count() == 1 and other.image is None
        assert other.evidence.currentItem() is None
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
    assert dlg.clamav_db() is None
    dlg.clamav.setText(" /db ")
    assert dlg.clamav_db() == "/db"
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


def test_timeline_tz_range_annotations_report_verify(qapp, fake, tmp_path, monkeypatch):
    img, shown = fake
    win = MainWindow()
    ct = win.ct
    try:
        win.new_case(str(tmp_path / "t"))
        win.add_image(img)
        assert win.run_scan([]) == 0
        assert ct.build_timeline() == 0 and win.tabs.currentWidget() is ct.indexed
        assert ct.timeline_file is None
        assert ct.export_disk_timeline() == 0 and win.tabs.currentWidget() is ct.timeline
        assert ct.timeline_file and "/exports/timeline-disk-pall-v0-" in ct.timeline_file
        rows = ct.timeline.model.rows
        assert any(r["path"] == "/note.txt" and r["time"] == "1970-01-01T00:00:03.000000000Z" for r in rows)
        assert ct.set_tz("Europe/Warsaw")
        assert any(r["time"].startswith("1970-01-01T01:00:03") for r in ct.timeline.model.rows)
        assert win.artifacts.model.rows[0]["time"].endswith("+01:00")
        assert not ct.set_tz("Mars/Olympus") and shown and win.tz == "Europe/Warsaw"
        ct.dates.set_values("any", "after", "01.01.1970")
        assert ct.dates.apply()
        assert ct.timeline.model.rowCount() == 0 and win.artifacts.model.rowCount() == 0
        ct.dates.set_values("modified", "before", "02.01.1970")  # artifact events have no MACB letter
        modified = [r for r in ct.timeline.all_rows if "M" in r["macb"]]
        assert ct.dates.apply() and ct.timeline.model.rowCount() == len(modified) > 0
        ct.dates.set_values("created", "before", "02.01.1970")
        assert ct.dates.apply() and ct.timeline.model.rowCount() == 0  # FakeFs has no birth times
        ct.dates.set_reference(10 * NS, "manual")
        ct.dates.set_values("any", "between", "1min", "obraz")  # 1970-01-01 01:00:00..01:00:10 Warsaw
        assert ct.dates.apply() and ct.timeline.model.rowCount() == len(ct.timeline.all_rows)
        ct.dates.set_values("any", "after", "zła data")
        assert not ct.dates.apply() and "bad date" in ct.dates.error
        ct.dates.clear()
        assert ct.timeline.model.rowCount() == len(ct.timeline.all_rows) and ct.dates.rule() is None
        ct.timeline.sort_column("path", descending=True)
        paths = [r["path"] for r in ct.timeline.model.rows]
        assert paths == sorted(paths, key=str.lower, reverse=True)
        ct.timeline.sort_column("time")
        times = [r["ts_ns"] for r in ct.timeline.model.rows]
        assert times == sorted(times)
        # tag the first artifact, note the evidence, bookmark a file
        win.tabs.setCurrentWidget(win.artifacts)
        win.artifacts.view.selectRow(0)
        assert ct.current_target()[0] == "artifact" and ct.annotate("tag", "malware") == 0
        win.tabs.setCurrentWidget(ct.annotations)
        assert ct.current_target() == ("evidence", "1") and ct.annotate("note", "dysk z biura") == 0
        assert ct.annotate("bookmark", "x") == 1 and "Bookmarks are for files" in shown[-1]
        win.tabs.setCurrentWidget(win.files)
        win.files.tree.setCurrentItem(win.files.tree.topLevelItem(1))
        assert ct.current_target() == ("file", "1:/note.txt") and ct.annotate("bookmark", "ważny") == 0
        kinds = {(r["type"], r["text"]) for r in ct.annotations.all_rows}
        assert {("tag", "malware"), ("note", "dysk z biura"), ("bookmark", "ważny")} <= kinds
        assert win.artifacts.all_rows[0]["tags"] == "malware"
        from analizator.gui.report_preview import ReportOptions

        monkeypatch.setattr("analizator.gui.case_tabs.review_report", lambda *_: ReportOptions())
        assert ct.export_report(str(win.case.dir / "raport")) == 0 and (win.case.dir / "raport.html").is_file()
        assert ct.export_report(str(win.case.dir / "raport.pdf")) == 0
        assert (win.case.dir / "raport.pdf").read_bytes().startswith(b"%PDF")
        res = ct.verify_audit()
        assert res.ok and res.entries >= 8 and "Audit log OK" in shown[-1]
        # A legacy export has no verified source. Require an explicit selection.
        again = MainWindow(case=win.ct.win.case.dir.as_posix())
        assert again.ct.timeline_file is None
        saved = again.ct.exports.findData(ct.timeline_file)
        assert saved > 0
        again.ct._select_export(saved)
        assert again.ct.timeline_file == ct.timeline_file and again.ct.timeline.all_rows
        again.close()
    finally:
        win.close()


def test_files_date_filter_hides_and_lists(qapp, fake, tmp_path):
    img, shown = fake
    win = MainWindow()
    files = win.files
    try:
        win.load_image(img)
        assert files.dates.ref_ns is not None and files.dates.ref_source in ("file created", "file modified")
        assert files.tree.topLevelItemCount() == 2
        files.dates.set_values("modified", "after", "01.01.1970 00:00:02")
        assert files.dates.apply()
        note = files.tree.topLevelItem(1)
        assert note.text(0) == "note.txt" and not note.isHidden()
        files.dates.set_values("modified", "before", "01.01.1970 00:00:03")
        library = files.tree.topLevelItem(0)
        assert files.dates.apply() and note.isHidden() and library.isHidden()  # no match inside either
        files.dates.set_values("modified", "between", "01.01.1970 00:00:03", "01.01.1970 00:00:03")
        assert files.find_dates() == 2 and not files.found.isHidden()
        assert {r["path"] for r in files.found.all_rows} == {"/note.txt", "/Library/LaunchAgents/evil.plist"}
        files.found.sort_column("path")
        files.found.open_cell(0, 0)
        assert files.current_path() == "/Library/LaunchAgents/evil.plist"
        files.dates.set_values("created", "between", "01.01.1970", "01.01.1970")
        assert files.dates.apply() and files.found.all_rows == []  # the list follows the filter
        files.dates.clear()
        assert files.found.isHidden() and not note.isHidden()
    finally:
        win.close()


def test_date_filter_keeps_only_folders_with_matches(qapp, fake, monkeypatch):
    """Marcin's NTFS report: "created after 02.12.2024" still listed old folders."""
    img, _shown = fake
    monkeypatch.setitem(MTIMES, "/Library/LaunchAgents/evil.plist", 10 * NS)
    win = MainWindow()
    files = win.files
    try:
        win.load_image(img)
        library, note = files.tree.topLevelItem(0), files.tree.topLevelItem(1)
        files.dates.set_values("modified", "after", "01.01.1970 00:00:05")
        assert files.dates.apply()
        assert not library.isHidden() and note.isHidden()  # Library holds the only match
        library.setExpanded(True)
        agents = library.child(0)
        assert agents.text(0) == "LaunchAgents" and not agents.isHidden()
        agents.setExpanded(True)
        assert agents.child(0).text(0) == "evil.plist" and not agents.child(0).isHidden()
        files.dates.set_values("modified", "after", "01.01.1970 00:00:11")
        assert files.dates.apply() and library.isHidden() and note.isHidden()
        # a folder whose own date matches but holds no matching file is hidden too
        monkeypatch.setitem(MTIMES, "/Library", 20 * NS)
        files.dates.set_values("modified", "after", "01.01.1970 00:00:11")
        assert files.dates.apply() and library.isHidden()
        files.dates.clear()
        assert not library.isHidden() and not note.isHidden()
    finally:
        win.close()


def test_broken_audit_is_reported(qapp, fake, tmp_path, monkeypatch):
    img, shown = fake
    monkeypatch.setattr(runner.JobDialog, "exec", lambda self: 0)  # failed jobs keep their dialog open
    win = MainWindow()
    try:
        win.new_case(str(tmp_path / "b"))
        win.add_image(img)
        audit = win.case.dir / "audit.jsonl"
        audit.write_text(audit.read_text().replace("hash_done", "hash_DONE"))
        assert not win.ct.verify_audit().ok and "FAILED" in shown[-1]
        from analizator.gui.report_preview import ReportOptions

        monkeypatch.setattr("analizator.gui.case_tabs.review_report", lambda *_: ReportOptions())
        assert win.ct.export_report(str(tmp_path / "r.html")) == 3 and "FAILED verification" in shown[-1]
    finally:
        win.close()


def test_locked_image_asks_for_password_and_passes_it_on(qapp, fake, tmp_path, monkeypatch):
    from analizator.gui import app as app_mod
    from analizator.gui import dialogs

    img, shown = fake
    seen = []

    class LockedSession(app_mod.Session):
        def __init__(self, path, tz=None, unlock=None, key_id=None):
            seen.append(unlock)
            if unlock != ("password", "dobre"):
                raise RuntimeError("encrypted disk image: a password is needed (--password-env/--password-prompt)")
            super().__init__(path, tz)

    monkeypatch.setattr(app_mod, "Session", LockedSession)
    answers = iter([None, jobs.Unlock("password", "zle", "nakaz"), jobs.Unlock("password", "dobre", "nakaz")])
    monkeypatch.setattr(app_mod, "ask_unlock", lambda *a: next(answers))
    win = MainWindow()
    try:
        win.load_image(img)  # first prompt cancelled: error shown, nothing opened
        assert win.session is None and "password is needed" in shown[-1]
        win.load_image(img)  # wrong password, asked again, then the right one
        assert win.session is not None and seen[-1] == ("password", "dobre")
        t = win.target()
        assert t.unlock.secret == "dobre" and "--password-env" in t.args()
    finally:
        win.close()
    assert dialogs.is_locked_error("volume 0 is encrypted and locked") and not dialogs.is_locked_error("boom")


def test_unlock_dialog_validates(qapp, monkeypatch):
    from analizator.gui import dialogs

    calls = iter([("", "x"), ("pw", "nakaz")])

    def fake_exec(self):
        secret, basis = next(calls)
        self.secret.setText(secret)
        self.basis.setText(basis)
        return 1

    monkeypatch.setattr(dialogs.UnlockDialog, "exec", fake_exec)
    u = dialogs.ask_unlock(None, "x.dmg")
    assert (u.kind, u.secret, u.legal_basis) == ("password", "pw", "nakaz")
    assert dialogs.UnlockDialog(None, "x").secret.echoMode() == QLineEdit.EchoMode.Password


def test_child_gets_secret_only_through_environment(qapp):
    class Echo(jobs.Job):
        def argv(self):
            return [sys.executable, "-c", f"import os, sys; print(os.environ['{jobs.SECRET_VAR}'], sys.argv[1:])"]

    code, out = runner.run_job(None, Echo("echo", (), env={jobs.SECRET_VAR: "s3cret"}))
    assert code == 0 and out[0] == "s3cret []"


def test_incident_tabs(qapp, tmp_path):
    from analizator.commands import Case
    from analizator.contracts.types import Artifact

    case = Case(str(tmp_path / "incident.noindex"), "mm", False)
    url = "https://example.org"
    try:
        case.db.add_artifact(Artifact("memory", "memory_url", "/ram", None, {"value": url}))
        case.db.add_artifact(Artifact("browser", "browser_visit", "/db", 460, {"url": url}))
    finally:
        case.close()
    win = MainWindow()
    try:
        assert win.open_case(str(case.dir))
        ct = win.ct
        assert len(ct.timeline.all_rows) == 1
        assert len(ct.dashboard.all_rows) == 2
        rel = ct.relations
        win.tabs.setCurrentWidget(rel)
        assert [r["id"] for r in rel.members.model.rows] == [2, 1]
        rel.members.view.selectRow(1)
        assert not rel.jump.isEnabled()
        rel.members.view.selectRow(0)
        assert ct.current_target() == ("artifact", "2")
        rel.jump.click()
        assert win.tabs.currentWidget() is ct.timeline and ct.timeline.selected()["id"] == 2
        win.tabs.setCurrentWidget(rel)
        rel.groups.set_column_filter("value", frozenset({"none"}))
        assert not rel.members.model.rows
    finally:
        win.close()


def test_document_tabs(qapp, fake, monkeypatch):
    from time import monotonic
    from types import SimpleNamespace

    from analizator.gui import documents_view, model

    for module in (commands_fs, model):
        monkeypatch.setattr(module, "scan_partitions", lambda *_: SimpleNamespace(partitions=[]))

    img, _ = fake
    monkeypatch.setitem(TREE, "/note.PDF.exe", ("file", b"fixture"))
    monkeypatch.setattr(documents_view, "analyze", lambda *_: ("static report", True, "Test.Signature"))
    win = MainWindow()
    view = win.documents

    def wait_ready():
        end = monotonic() + 10
        while view.task and monotonic() < end:
            qapp.processEvents()
        assert view.task is None

    try:
        win.load_image(img)
        assert not win.actions_by_name["malicious"].isVisible()
        win.actions_by_name["interesting"].trigger()
        wait_ready()
        assert [view.bar.tabData(i) for i in range(view.bar.count())] == ["TXT (MD)", "DoubleExt"]
        view.bar.setCurrentIndex(1)
        view.table.view.selectRow(0)
        view.inspect.click()
        wait_ready()
        assert view.report.toPlainText() == "static report"
        assert view.bar.tabData(2) == "Review"
        assert win.actions_by_name["malicious"].isVisible()
        assert win.tabs.indexOf(view.bad) == win.tabs.indexOf(view) + 1
        view.reset()
        assert win.tabs.indexOf(view.bad) == -1
    finally:
        win.close()


def test_saved_case_view_and_offline_index(qapp, fake, tmp_path, monkeypatch):
    from types import SimpleNamespace

    from analizator.gui import model
    from analizator.gui.index_view import IndexView

    for module in (commands_fs, model):
        monkeypatch.setattr(module, "scan_partitions", lambda *_: SimpleNamespace(partitions=[]))
    img, shown = fake
    win = MainWindow()
    try:
        assert win.new_case(str(tmp_path / "saved"))
        assert win.add_image(img)
        vol = win.session.catalog
        vol.build(win.session, lambda: False)
        vol.results.put(vol.key, "report", "/note.txt", ["saved report", True, ""])
        win.artifacts.filter.setText("test filter")
        win.tabs.setCurrentWidget(win.artifacts)
    finally:
        win.close()
    os.remove(img)
    other = MainWindow(case=str(tmp_path / "saved.noindex"))
    try:
        assert other.session is None
        assert other.artifacts.filter.text() == "test filter"
        assert other.tabs.currentWidget() is other.artifacts
        dialog = IndexView(other)
        dialog.search.setText("hello")
        dialog.reset()
        dialog.table.view.selectRow(0)
        assert "saved report" in dialog.preview.toPlainText()
        assert not shown
    finally:
        other.close()
