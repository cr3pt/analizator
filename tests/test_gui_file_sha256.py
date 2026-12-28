import hashlib
from types import SimpleNamespace

import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
from PySide6.QtCore import QSignalBlocker, QTimer
from PySide6.QtWidgets import QApplication, QMenu

from analizator.contracts.types import FileEntry
from analizator.fsbackend import InProcessFs
from analizator.gui.app import MainWindow
from analizator.gui.i18n import tr
from analizator.gui.model import row_from_entry


def test_right_click_copies_exact_allocated_stream_only(qtbot, monkeypatch):
    entries = [FileEntry("/sample.pdf:other", 2, "file", 7), FileEntry("/folder", 3, "dir", 0),
               FileEntry("/deleted", 4, "file", 20, False)]
    reads = []
    errors = []

    def read(path, offset, length):
        reads.append((path, offset, length))
        return b"fixture"[offset:offset + length]

    fs = InProcessFs(SimpleNamespace(fs_type="ntfs", stat=lambda path: next(e for e in entries if e.path == path),
                                    read=read))
    session = SimpleNamespace(fs=fs, fs_type="ntfs", tz=None, close=lambda: None,
                              children=lambda _p: [row_from_entry(e) for e in entries])
    win = MainWindow()
    qtbot.addWidget(win)
    monkeypatch.setattr(win, "_error", errors.append)
    win.resize(1400, 800)
    win.central.setCurrentWidget(win.tabs)
    win.tabs.setCurrentWidget(win.files)
    win.show()
    win.session = win.files.session = session
    win.files.analysis_ready = lambda: True
    win.files._populate(None, "/")
    offered = []

    def right_click():
        menu = QApplication.activePopupWidget()
        assert isinstance(menu, QMenu)
        action = next((a for a in menu.actions() if a.text() == tr("Copy SHA-256")), None)
        offered.append(action is not None)
        menu.close()
        if action is not None:
            action.trigger()

    for i in range(len(entries)):
        item = win.files.tree.topLevelItem(i)
        with QSignalBlocker(win.files.tree):
            QTimer.singleShot(0, right_click)
            win.files._context_menu(win.files.tree.visualItemRect(item).center())
    assert offered == [True, False, False]
    assert reads == [("/sample.pdf:other", 0, 7)]
    expected = hashlib.sha256(b"fixture").hexdigest()
    assert QApplication.clipboard().text() == expected
    assert win.statusBar().currentMessage() == tr("SHA-256 copied.")

    win.copy_file_sha256("/sample.pdf:other", (22, 7))  # stale row
    assert errors == [tr("Could not calculate SHA-256 for the selected file.")]
    assert QApplication.clipboard().text() == expected
    assert reads == [("/sample.pdf:other", 0, 7)]
