# FILE: tests/test_gui_snapshot.py
"""APFS snapshot choice in the GUI (T-010d4): panel list, Files tab, job arguments."""
import os

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from analizator.gui import jobs
from analizator.gui.app import MainWindow
from tests.apfs_fixture import SNAP, write_raw

pytestmark = pytest.mark.integration


def test_target_args_with_snapshot() -> None:
    assert jobs.Target("x.dd", 2, 0, None, SNAP).args() == ["x.dd", "--partition", "2", "--snapshot", SNAP]


@pytest.fixture(scope="module")
def qapp():
    return QApplication.instance() or QApplication([])


def test_snapshot_combo_switches_files(qapp, tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(MainWindow, "_error", lambda self, text: pytest.fail(text))
    win = MainWindow(write_raw(tmp_path / "apfs.raw"))
    try:
        combo = win.panel.snapshot
        assert combo.isEnabled() and combo.count() == 2 and combo.itemData(1) == SNAP
        assert "2026-11-22T12:00:00" in combo.itemText(1)
        assert not win.files.reveal("/Users/jdoe/Pictures/IMG_0001.jpg")  # deleted on the live volume
        combo.setCurrentIndex(1)
        assert win.files.reveal("/Users/jdoe/Pictures/IMG_0001.jpg")
        assert win.target().snapshot == SNAP and "--snapshot" in win.target().args()
        assert "snapshot" in win.status.text()
        combo.setCurrentIndex(0)
        assert win.target().snapshot is None
    finally:
        win.close()
