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
def test_export_and_hashlist_from_files_tab(qapp, noindex_dir, monkeypatch):
    from analizator.gui import export_flow
    from analizator.gui.app import MainWindow

    img, files = _ext4(noindex_dir)
    case = noindex_dir / "case.noindex"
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
    csv_out = str(noindex_dir / "h.csv")
    assert win.hash_list(csv_out) == 0
    _wait(win, qapp)
    rows = list(csv.reader(open(csv_out, encoding="utf-8")))[1:]
    assert {r[5] for r in rows} == {f"/{k}" for k, v in files.items() if k.startswith("docs/") and v}
    assert all(r[2] == hashlib.sha256(files[r[5][1:]]).hexdigest() for r in rows)
    assert os.stat(csv_out).st_mode & 0o222 == 0
    win.close()


def test_convert_job():
    u = jobs.Unlock("recovery", "1-2", "court order")
    t = jobs.Target("/d/bl.raw", 2, unlock=u)
    whole = jobs.convert_job("/c", t, "/o/x.E01", True)
    assert whole.args == ("convert", "--case", "/c", "/d/bl.raw", "--out", "/o/x.E01") and whole.env == {}
    part = jobs.convert_job("/c", t, "/o/p.dd", False)
    assert part.args[:6] == ("convert", "--case", "/c", "/d/bl.raw", "--partition", "2")
    assert "--recovery-key-env" in part.args and part.writes == "/o/p.dd"


@pytest.mark.skipif(importlib.util.find_spec("pyewf") is None, reason="libewf-python not installed")
def test_convert_from_gui(qapp, noindex_dir):
    from analizator.gui.app import MainWindow

    src = os.path.join(os.path.dirname(__file__), "data", "ext2.E01")
    case = noindex_dir / "case.noindex"
    assert cli.main(["hash", src, "--case", str(case)]) == 0
    win = MainWindow()
    assert win.open_case(str(case)) and win.add_image(src) and win.actions_by_name["convert"].isEnabled()
    out = str(noindex_dir / "c.dd")
    assert win.convert_image(out, True) == 0
    _wait(win, qapp)
    assert hashlib.md5(open(out, "rb").read()).hexdigest() == "196066add11fb71c4c49cf1bb50d6d24"
    win.close()


def test_evidence_paths_in_dialogs_are_plain_text(qapp, monkeypatch):
    """A file name such as <img src=...> must not be rendered: Qt would open that host or UNC path."""
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QInputDialog, QLabel, QMessageBox, QWidget

    from analizator.gui import dialogs, unpack_flow
    from analizator.gui.export_flow import ExportDialog

    evil = '/Users/a/<img src="\\\\host\\s\\x.png"><b>name</b>'
    parent = QWidget()
    dialog = ExportDialog(parent, evil, False)
    assert all(lbl.textFormat() == Qt.TextFormat.PlainText for lbl in dialog.findChildren(QLabel)
               if "img" in lbl.text())
    seen: list[tuple[str, object]] = []

    def record(self):  # type: ignore[no-untyped-def]
        seen.extend((lbl.text(), lbl.textFormat()) for lbl in self.findChildren(QLabel) if "img" in lbl.text())
        return 0

    monkeypatch.setattr(QInputDialog, "exec", record)
    monkeypatch.setattr(QMessageBox, "exec", record)
    assert dialogs.ask_text(None, "Note", "Note for file 1:" + evil) is None
    assert unpack_flow.confirm(None, "/tmp/<img src=x.png>.zip", "ZIP") is False
    assert len(seen) == 2 and all(fmt == Qt.TextFormat.PlainText for _, fmt in seen)
    parent.deleteLater()


def test_gui_export_metadata_opt_in(qapp, monkeypatch):
    from types import SimpleNamespace

    from PySide6.QtWidgets import QWidget

    from analizator.gui import export_flow

    parent = QWidget()
    target = jobs.Target("/disk.img", 1)
    captured = []
    win = SimpleNamespace(case=SimpleNamespace(dir="/c"), examiner=None,
                          run_background=lambda job: captured.append(job) or 0)
    monkeypatch.setattr(export_flow, "_selection", lambda _: (target, "/a.txt", False))

    def select(parent_arg, path, is_dir):
        dialog = actual(parent, path, is_dir)
        assert not dialog.include_ads.isChecked()
        assert not dialog.include_xattrs.isChecked()
        dialog.include_ads.setChecked(True)
        dialog.include_xattrs.setChecked(True)
        return dialog

    actual = export_flow.ExportDialog
    monkeypatch.setattr(actual, "exec", lambda self: 1)
    monkeypatch.setattr(export_flow, "ExportDialog", select)
    assert export_flow.export_selected(win) == 0
    assert captured[0].args[-4:] == ("--path", "/a.txt", "--include-ads", "--include-xattrs")
