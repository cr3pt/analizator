# FILE: tests/test_gui_case_fields.py
"""New case = folder picker + case name (not a save-file dialog); pickers start in a sensible folder."""
import os
from datetime import date
from pathlib import Path

import pytest

from analizator.gui import wizard_plan as wp


def test_new_case_path_and_defaults(tmp_path):
    assert wp.default_case_root() == Path.home() / "analizator-cases"
    assert wp.default_case_name(date(2026, 12, 13)) == "case-2026-12-13"
    assert wp.new_case_path(str(tmp_path), " s1 ") == str(tmp_path / "s1")
    for loc, name, msg in (("", "x", "folder"), (str(tmp_path), " ", "name"), (str(tmp_path), "..", "folder name"),
                           (str(tmp_path), "a\\b", "folder name"), (str(tmp_path), "c:d", "folder name")):
        with pytest.raises(ValueError, match=msg):
            wp.new_case_path(loc, name)
    assert wp.existing_ancestor(tmp_path / "a" / "b") == tmp_path


qt = pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication, QDialog, QFileDialog  # noqa: E402

from analizator.gui import case_fields, dialogs  # noqa: E402


@pytest.fixture(scope="module")
def qapp():
    return QApplication.instance() or QApplication([])


def test_pickers_are_folder_pickers_starting_in_known_folder(qapp, tmp_path, monkeypatch):
    seen = []

    def fake_dir(parent, title, start, opts):
        seen.append((start, opts))
        return str(tmp_path)

    monkeypatch.setattr(QFileDialog, "getExistingDirectory", staticmethod(fake_dir))
    monkeypatch.setitem(dialogs._last, "dir", "")
    assert dialogs.pick_dir(None, "t", str(tmp_path / "not" / "yet")) == str(tmp_path)
    assert seen[0][0] == str(tmp_path)
    assert seen[0][1] & QFileDialog.Option.ShowDirsOnly and seen[0][1] & QFileDialog.Option.DontUseNativeDialog
    dialogs.pick_dir(None, "t")
    assert seen[1][0] == str(tmp_path)  # last folder used
    monkeypatch.setitem(dialogs._last, "dir", "")
    dialogs.pick_dir(None, "t")
    assert seen[2][0] == str(Path.home())

    fields = case_fields.NewCaseFields()
    fields.browse()
    fields.name.setText("s")
    assert fields.location.text() == str(tmp_path) and fields.path() == str(tmp_path / "s.noindex")
    assert fields.preview.text() == str(tmp_path / "s.noindex")


def test_new_case_dialog_validates_and_main_window_uses_it(qapp, tmp_path, monkeypatch):
    dlg = case_fields.NewCaseDialog(None)
    dlg.fields.location.setText(str(tmp_path))
    dlg.fields.name.setText("")
    dlg.accept()
    assert dlg.result() != QDialog.DialogCode.Accepted and "name" in dlg.error.text()
    (tmp_path / "full.noindex").mkdir()
    (tmp_path / "full.noindex" / "x").write_text("x")
    dlg.fields.name.setText("full")
    dlg.accept()
    assert "not empty" in dlg.error.text()
    dlg.fields.name.setText("ok")
    dlg.accept()
    assert dlg.result() == QDialog.DialogCode.Accepted and dlg.result_path == str(tmp_path / "ok.noindex")

    from analizator.gui import app

    win = app.MainWindow.__new__(app.MainWindow)
    made = []
    monkeypatch.setattr(app, "ask_new_case", lambda parent: str(tmp_path / "ok.noindex"))
    win.new_case = lambda path: made.append(path) and False
    app.MainWindow.new_case_dialog(win)
    assert made == [str(tmp_path / "ok.noindex")]
