# FILE: src/analizator/gui/dialogs.py
"""Small dialog helpers (T-040b).

File pickers never use the native macOS panel: NSOpenPanel shows Quick Look previews and thumbnails
of the files it lists, and evidence must not be rendered by system components (SPEC 4.1).
"""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFileDialog, QInputDialog, QMessageBox, QWidget

from analizator.commands_fs import printable

_OPTS = QFileDialog.Option.DontUseNativeDialog


def pick_open(parent: QWidget, title: str, filters: str = "") -> str:
    path, _ = QFileDialog.getOpenFileName(parent, title, "", filters, options=_OPTS)
    return path


def pick_save(parent: QWidget, title: str, filters: str = "") -> str:
    path, _ = QFileDialog.getSaveFileName(parent, title, "", filters, options=_OPTS)
    return path


def pick_dir(parent: QWidget, title: str) -> str:
    return QFileDialog.getExistingDirectory(parent, title, "", _OPTS | QFileDialog.Option.ShowDirsOnly)


def ask_text(parent: QWidget, title: str, label: str, default: str = "") -> str | None:
    text, ok = QInputDialog.getText(parent, title, label, text=default)
    return text if ok else None


def message(parent: QWidget, text: str, warning: bool = True) -> None:
    box = QMessageBox(parent)
    box.setIcon(QMessageBox.Icon.Warning if warning else QMessageBox.Icon.Information)
    box.setWindowTitle("analizator")
    box.setTextFormat(Qt.TextFormat.PlainText)
    box.setText(printable(text).replace("\\u000a", "\n"))
    box.exec()
