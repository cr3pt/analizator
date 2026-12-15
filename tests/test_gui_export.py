"""GUI export and hash list (T-064c): jobs and the background run from the Files tab (offscreen)."""
import csv
import hashlib
import importlib.util
import os
import time

import pytest

from analizator import cli
from analizator.gui import jobs
from tests.test_export import _ext4


def test_jobs():
    t = jobs.Target("/d/disk.E01", 2)
    j = jobs.export_job("/c", t, "/Users", True, True, "ex")
    assert j.args == ("export", "--case", "/c", "--examiner", "ex", "/d/disk.E01", "--partition", "2",
                      "--path", "/Users", "-r", "--keep-names")
    assert jobs.export_job("/c", t, "/a.txt", False, False).args[-2:] == ("--path", "/a.txt")
    h = jobs.hashlist_job("/c", t, "/o/h.csv", "/Users")
    assert h.args[-4:] == ("--path", "/Users", "--out", "/o/h.csv") and h.writes == "/o/h.csv"


@pytest.fixture(scope="module")
def qapp():
    qtw = pytest.importorskip("PySide6.QtWidgets")
    return qtw.QApplication.instance() or qtw.QApplication([])


def _wait(win, qapp):
    deadline = time.monotonic() + 60
    while win.scanning and time.monotonic() < deadline:
        qapp.processEvents()
        time.sleep(0.05)
    assert not win.scanning


@pytest.mark.skipif(importlib.util.find_spec("pytsk3") is None, reason="pytsk3 not installed")
def test_export_and_hashlist_from_files_tab(qapp, tmp_path, monkeypatch):
    from analizator.gui import export_flow
    from analizator.gui.app import MainWindow

    img, files = _ext4(tmp_path)
    case = tmp_path / "case.noindex"
    assert cli.main(["hash", img, "--case", str(case)]) == 0
    win = MainWindow()
    assert win.open_case(str(case)) and win.add_image(img)
    assert win.actions_by_name["export"].isEnabled() and win.actions_by_name["hashlist"].isEnabled()
    assert win.files.reveal("/docs") and win.files.current_kind() == "dir"
    monkeypatch.setattr(export_flow.ExportDialog, "exec", lambda self: self.keep_names.setChecked(True) or 1)
    assert win.export_files() == 0
    _wait(win, qapp)
    (out,) = (case / "exported").iterdir()
    got = {str(p.relative_to(out / "files")): p.read_bytes() for p in (out / "files").rglob("*") if p.is_file()}
    assert got["docs/sub/big.bin"] == files["docs/sub/big.bin"] and got["docs/empty"] == b""
    csv_out = str(tmp_path / "h.csv")
    assert win.hash_list(csv_out) == 0
    _wait(win, qapp)
    rows = list(csv.reader(open(csv_out, encoding="utf-8")))[1:]
    assert {r[5] for r in rows} == {f"/{k}" for k, v in files.items() if k.startswith("docs/") and v}
    assert all(r[2] == hashlib.sha256(files[r[5][1:]]).hexdigest() for r in rows)
    assert os.stat(csv_out).st_mode & 0o222 == 0
    win.close()
