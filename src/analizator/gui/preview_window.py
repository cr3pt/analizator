# FILE: src/analizator/gui/preview_window.py
"""Separate, resizable preview window of one evidence file (T-062): the Files tabs on their own.

Opened by a double click in the Files tree or on a Path cell; several can be open at once. The main
window closes them when the image or partition they read from goes away (MainWindow.close_previews).
"""
from PySide6.QtCore import Qt
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import QVBoxLayout, QWidget

from analizator.commands_fs import printable
from analizator.gui.dump_view import CHUNK
from analizator.gui.file_tabs import FileTabs
from analizator.gui.model import Session


class PreviewWindow(QWidget):
    def __init__(self, session: Session, path: str, parent: QWidget | None = None) -> None:
        super().__init__(parent, Qt.WindowType.Window)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.path = path
        self.setWindowTitle(f"{printable(path.rsplit('/', 1)[-1] or path)} — {printable(path)}")
        self.tabs = FileTabs(text_limit=CHUNK)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(6, 6, 6, 6)
        self.tabs.header.close_btn.clicked.connect(self.close)
        self.tabs.header.close_btn.show()
        lay.addWidget(self.tabs.header)
        lay.addWidget(self.tabs)
        for keys in (QKeySequence(QKeySequence.StandardKey.Close), QKeySequence(Qt.Key.Key_Escape)):
            QShortcut(keys, self, self.close)
        self.resize(1000, 700)
        self.tabs.show_file(session, path)
