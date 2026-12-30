"""The recorded evidence location can be checked without reopening or substituting a source."""
import os
from contextlib import closing

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from analizator.commands import Case
from analizator.contracts.types import ImageInfo
from analizator.gui import case_panel
from analizator.gui.app import EVIDENCE_ROLE, MainWindow


@pytest.fixture(scope="module")
def qapp():
    return QApplication.instance() or QApplication([])


def test_reopen_after_evidence_move_preserves_original_path(qapp, tmp_path, monkeypatch):
    folder = tmp_path / "case.noindex"
    disk = tmp_path / "evidence.dd"
    disk.write_bytes(b"evidence")
    with closing(Case(str(folder), "Examiner", False)) as case:
        case.db.add_evidence(ImageInfo(str(disk), 8, "raw", 512))
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    disk.rename(elsewhere / disk.name)
    before = (folder / "case.db").read_bytes()
    win = MainWindow()
    try:
        monkeypatch.setattr(win, "load_image", lambda *_: pytest.fail("opened a different source"))
        assert win.open_case(str(folder))
        assert win.session is None and win.image is None
        row = win.evidence.currentItem()
        assert row.data(EVIDENCE_ROLE) == str(disk)
        assert "Recorded path unavailable" in row.text()
        assert win.status.text() == "Image offline · open Case index"
        assert win.actions_by_name["index"].isEnabled()
        assert win.actions_by_name["scan"].isEnabled()  # explicit retry when the drive has been remounted
        assert (folder / "case.db").read_bytes() == before
    finally:
        win.close()


def test_location_dialog_checks_all_registered_types_on_request(qapp, tmp_path, monkeypatch):
    folder = tmp_path / "case.noindex"
    ram = tmp_path / "ram.mem"
    ram.write_bytes(b"RAM")
    missing = tmp_path / "moved.ad1"
    with closing(Case(str(folder), "Examiner", False)) as case:
        for path, fmt in ((ram, "memory"), (missing, "ad1"), ("relative.dd", "raw")):
            case.db.add_evidence(ImageInfo(str(path), 3, fmt, 512))
    win = MainWindow()
    try:
        assert win.open_case(str(folder))
        checked = []
        check = case_panel.path_availability

        def observe(path):
            checked.append(path)
            return check(path)

        def inspect(dialog):
            assert not checked
            assert {r["location"] for r in dialog.table.all_rows} == {"Location not checked"}
            dialog.check.click()
            assert [(r["format"], r["location"]) for r in dialog.table.all_rows] == [
                ("memory", "Recorded path present"),
                ("ad1", "Recorded path unavailable"),
                ("raw", "Location not checked"),
            ]
            return 0

        monkeypatch.setattr(case_panel, "path_availability", observe)
        monkeypatch.setattr(case_panel.EvidenceLocations, "exec", inspect)
        win.panel.locations.click()
        assert checked == [str(ram), str(missing), "relative.dd"]
    finally:
        win.close()


def test_open_case_menu_shows_saved_results_without_questions(qapp, tmp_path, monkeypatch):
    from PySide6.QtWidgets import QMessageBox

    from analizator.case_index import Results
    from analizator.contracts.types import Artifact
    from analizator.gui import app
    from analizator.gui.i18n import tr

    folder = tmp_path / "case.noindex"
    disk = tmp_path / "evidence.E01"
    disk.write_bytes(b"synthetic evidence")
    with closing(Case(str(folder), "Examiner", False)) as case:
        case.db.add_evidence(ImageInfo(str(disk), 18, "e01", 512))
        case.db.add_artifact(Artifact("fixture.log", "ordinary", "/saved-result", 1, {}))
        case.audit.append("Examiner", "scan_start", str(disk),
                          details={"run_id": "test-run", "partition": 7, "volume": 0, "preliminary": True,
                                   "detectors": ["yara"]})
        case.audit.append("Examiner", "scan_done", str(disk),
                          details={"run_id": "test-run", "status": "complete", "errors": 0,
                                   "artifacts": {"fixture": 1}})
    source = [str(disk), 7, 0, None, None]
    before = (folder / "case.db").read_bytes()
    scanned, images, passwords, checks = [], [], [], []
    win = MainWindow()
    availability = app.path_availability

    def track(path):
        checks.append(path)
        return availability(path)

    monkeypatch.setattr(app, "pick_dir", lambda *_args: str(folder))
    monkeypatch.setattr(app, "path_availability", track)
    monkeypatch.setattr(QMessageBox, "exec", lambda *_args: pytest.fail("unexpected opening prompt"))
    monkeypatch.setattr(win, "_case_keys", lambda *_args: passwords.append(True))
    monkeypatch.setattr(win, "load_image", lambda path, **kw: images.append((path, kw.get("restore"))))
    monkeypatch.setattr(win, "run_scan", lambda *_args, **_kw: scanned.append(True))
    try:
        for _ in range(2):
            win.actions_by_name["open"].trigger()
            assert win.tabs.currentWidget() is win.artifacts
            assert win.case.artifacts()[0]["path"] == "/saved-result"
            assert win.evidence.currentItem() is None
            assert win.saved_scans[0].detectors == ("yara",)
            assert tr("Preliminary scan") in win.status.text()
        assert not images and not passwords and not scanned and not checks
        assert (folder / "case.db").read_bytes() == before
        # The saved scope remains available after reading only saved results.
        from analizator.gui import view_state

        view_state.save(win)
        assert Results(folder).get("case", "view")["source"] == source
        win.evidence.setCurrentRow(0)
        assert images == [(str(disk), (7, 0))] and passwords == [True] and not scanned
        assert checks == [str(disk)]
    finally:
        win.close()


def test_starting_with_case_without_image_opens_offline(qapp, tmp_path, monkeypatch):
    folder = tmp_path / "case.noindex"
    with closing(Case(str(folder), "Examiner", False)) as case:
        case.db.add_evidence(ImageInfo("/path/on/unmounted/disk.E01", 18, "e01", 512))

    def unexpected(*_args, **_kwargs):
        pytest.fail("offline startup tried to open evidence")

    monkeypatch.setattr(MainWindow, "_case_keys", unexpected)
    monkeypatch.setattr(MainWindow, "load_image", unexpected)
    win = MainWindow(case=str(folder))
    try:
        assert win.case.dir == folder and win.evidence.currentItem() is None and win.session is None
    finally:
        win.close()


def _registered_pair(tmp_path):
    folder = tmp_path / "case.noindex"
    disk = tmp_path / "earlier.E01"
    other = tmp_path / "newer.E01"
    for image in (disk, other):
        image.write_bytes(b"synthetic evidence")
    with closing(Case(str(folder), "Examiner", False)) as case:
        for image in (disk, other):
            case.db.add_evidence(ImageInfo(str(image), 18, "e01", 512))
    return folder, disk, other


def test_scan_action_attaches_saved_disk_scope_after_offline_reopen(qapp, tmp_path, monkeypatch):
    from types import SimpleNamespace

    from PySide6.QtCore import QSignalBlocker

    from analizator.case_index import Results
    from analizator.gui import app, jobs, view_state
    from analizator.gui.scan_dialog import ScanDialog

    folder, disk, other = _registered_pair(tmp_path)
    win = MainWindow()
    found = []
    opens, scans, checks = [], [], []
    try:
        # Preferences written on successful browsing, even with no previous scan audit.
        win.case = app.CaseView(str(folder))
        unlock = jobs.Unlock("recovery", "credential-must-not-be-saved", "test")
        view_state.remember_disk(win, jobs.Target(str(disk), 7, 0, unlock, None, 2))
        scope = Results(folder).get("case", "last-opened-disk")
        assert scope == [str(disk), 7, 0, None, 2]
        win.case = None
        monkeypatch.setattr(app, "pick_dir", lambda *_: str(folder))
        monkeypatch.setattr(app, "path_availability", lambda path: checks.append(path) or "path_present")
        monkeypatch.setattr(win, "_case_keys", lambda *_: None)
        win.actions_by_name["open"].trigger()
        assert win.actions_by_name["scan"].isEnabled()
        assert not win.panel.open_saved.isHidden()
        assert disk.name in win.panel.saved_scope.text() and other.name not in win.panel.saved_scope.text()
        assert "VSS 2" in win.panel.saved_scope.text()
        assert not checks and win.session is None

        def load(path, *, restore):
            opens.append((path, restore))
            win.image = path
            win.session = win.files.session = SimpleNamespace(close=lambda: None)
            with QSignalBlocker(win.parts):
                win.parts.addItem("saved", 7)
                win.parts.setCurrentIndex(0)
            win.panel.show_snapshots([("saved snapshot", ("vss", 2))])

        monkeypatch.setattr(win, "load_image", load)
        monkeypatch.setattr(win, "_reopen", lambda: True)
        monkeypatch.setattr(ScanDialog, "exec", lambda dlg: found.append(win.target()) or 1)
        monkeypatch.setattr(win, "run_scan", lambda *_, **__: scans.append(win.target()))
        win.actions_by_name["scan"].trigger()
        assert opens == [(str(disk), (7, 0))]
        assert checks == [str(disk)]
        assert len(found) == len(scans) == 1
        assert found[0].image == str(disk) and found[0].partition == 7 and found[0].shadow == 2
        assert found == scans
        assert Results(folder).get("case", "last-opened-disk") == scope
    finally:
        win.close()


def test_missing_saved_disk_does_not_open_another_or_prompt_for_scan(qapp, tmp_path, monkeypatch):
    from analizator.case_index import Results
    from analizator.gui.scan_dialog import ScanDialog

    folder, disk, other = _registered_pair(tmp_path)
    Results(folder).put("case", "last-opened-disk", "", [str(disk), 7, 0, None, None])
    disk.unlink()
    win = MainWindow(case=str(folder))
    try:
        assert win.actions_by_name["scan"].isEnabled() and other.is_file()
        monkeypatch.setattr(win, "load_image", lambda *_args, **_kw: pytest.fail("opened a different source"))
        monkeypatch.setattr(ScanDialog, "exec", lambda *_: pytest.fail("scan dialog despite missing source"))
        win.actions_by_name["scan"].trigger()
        assert win.evidence.currentItem().data(EVIDENCE_ROLE) == str(disk)
        assert not win.session and win.image is None
        assert Results(folder).get("case", "last-opened-disk")[0] == str(disk)
    finally:
        win.close()


def test_missing_saved_snapshot_never_scans_live_volume(qapp, tmp_path, monkeypatch):
    from types import SimpleNamespace

    from PySide6.QtCore import QSignalBlocker

    from analizator.case_index import Results
    from analizator.gui.i18n import tr
    from analizator.gui.scan_dialog import ScanDialog

    folder, disk, _ = _registered_pair(tmp_path)
    expected = [str(disk), 7, 0, None, 2]
    Results(folder).put("case", "last-opened-disk", "", expected)
    win = MainWindow(case=str(folder))
    try:
        def load(path, *, restore):
            assert path == str(disk) and restore == (7, 0)
            win.image = path
            win.session = win.files.session = SimpleNamespace(close=lambda: None)
            with QSignalBlocker(win.parts):
                win.parts.clear()
                win.parts.addItem("saved partition", 7)
                win.parts.setCurrentIndex(0)
            win.panel.show_snapshots([])

        monkeypatch.setattr(win, "_case_keys", lambda *_: None)
        monkeypatch.setattr(win, "load_image", load)
        monkeypatch.setattr(ScanDialog, "exec", lambda *_: pytest.fail("switched from VSS to live scope"))
        win.actions_by_name["scan"].trigger()
        assert win.target() is None
        assert win.status.text() == tr("Saved volume or snapshot unavailable. Select it before scanning.")
        assert Results(folder).get("case", "last-opened-disk") == expected
    finally:
        win.close()


def test_locations_during_exclusive_scan_use_only_current_case(qapp, tmp_path, monkeypatch):
    import sqlite3
    from types import SimpleNamespace

    win = MainWindow()
    opened = []
    errors = []

    def inspect(dialog):
        opened.append([r["path"] for r in dialog.table.all_rows])
        dialog.check.click()
        return 0

    monkeypatch.setattr(win, "_error", errors.append)
    monkeypatch.setattr(case_panel.EvidenceLocations, "exec", inspect)
    try:
        for name in ("first", "second"):
            folder = tmp_path / (name + ".noindex")
            paths = [str(tmp_path / (name + suffix)) for suffix in (".dd", ".mem", ".ad1")]
            with closing(Case(str(folder), "Examiner", False)) as case:
                for path, fmt in zip(paths, ("raw", "memory", "ad1")):
                    case.db.add_evidence(ImageInfo(path, 8, fmt, 512))
            assert win.open_case(str(folder), load_evidence=False)
            with closing(sqlite3.connect(folder / "case.db")) as writer, monkeypatch.context() as scan:
                writer.execute("BEGIN EXCLUSIVE")
                scan.setattr(win, "scan_job", SimpleNamespace(running=True))
                scan.setattr(win, "scan_case", folder)
                win.panel.locations.click()
                assert not errors
                assert opened[-1] == paths
                assert writer.in_transaction
                writer.rollback()
            with closing(Case(str(folder), "Examiner", False)) as case:
                case.db.add_evidence(ImageInfo(str(folder / "new.dd"), 8, "raw", 512))
            win.panel.locations.click()
            assert opened[-1] == paths + [str(folder / "new.dd")]
    finally:
        win.close()
