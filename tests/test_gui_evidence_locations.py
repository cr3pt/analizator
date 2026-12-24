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
        assert not win.actions_by_name["scan"].isEnabled()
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
