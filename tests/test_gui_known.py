# FILE: tests/test_gui_known.py
"""View > Hide known files (NSRL): Files tree and Timeline filesystem events, offscreen."""
import pytest

pytest.importorskip("PySide6")

from analizator.detect.hashlist import HashDB
from analizator.gui import known_view
from analizator.gui.app import MainWindow
from tests.test_gui_flow import fake, qapp  # noqa: F401 - pytest fixtures

pytestmark = pytest.mark.integration
MD5_HELLO = "5d41402abc4b2a76b9719d911017c592"  # /note.txt


def names(win):
    return [win.files.tree.topLevelItem(i).text(0) for i in range(win.files.tree.topLevelItemCount())]


def test_hide_known_files_in_tree_and_timeline(qapp, fake, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setattr("analizator.gui.app.ask_yes", lambda *args, **kwargs: False)
    img, shown = fake
    hdb = str(tmp_path / "nsrl.db")
    db = HashDB(hdb)
    db.import_lines("nsrl", "good", [f"{MD5_HELLO} note"])
    db.close()
    win = MainWindow()
    try:
        known_view.set_enabled(win, False)
        win.new_case(str(tmp_path / "k"))
        win.add_image(img)
        assert names(win) == ["Library", "note.txt"] and win.known == set()
        assert win.run_scan([], hashdb=hdb) == 0
        assert win.known == {"/note.txt"} and names(win) == ["Library", "note.txt"]  # off by default
        assert win.ct.export_disk_timeline() == 0
        fs_rows = lambda: [r["path"] for r in win.ct.timeline.model.rows if r["source"] == "fs"]  # noqa: E731
        assert "/note.txt" in fs_rows()

        known_view.set_enabled(win, True)
        assert names(win) == ["Library"] and "/note.txt" not in fs_rows()
        assert "/Library/LaunchAgents/evil.plist" in fs_rows()
        assert win.artifacts.model.rows  # artifacts are never hidden
        win._reopen()  # partition reopened: still hidden, and the status bar says how many
        assert names(win) == ["Library"] and "known files hidden: 1" in win.status.text()
        assert not win.files.reveal("/note.txt")

        known_view.set_enabled(win, False)
        assert names(win) == ["Library", "note.txt"] and "/note.txt" in fs_rows()
        assert not shown
    finally:
        known_view.set_enabled(win, False)
        win.close()
