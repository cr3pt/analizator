# FILE: src/analizator/gui/cell_dialog.py
"""Small window with the full text of one table cell and its whole row (T-040i).

Opened by a double click on a cell that is not a file (e.g. a command line with its arguments).
Read-only and selectable, with Copy. JSON cells are pretty-printed; every line passes printable()
again, because decoding JSON can turn \\uXXXX escapes back into control or bidi characters.
"""
import json
from collections.abc import Callable, Sequence
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtGui import QFontDatabase, QGuiApplication
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from analizator.commands_fs import printable
from analizator.gui.column_filter import cell
from analizator.gui.i18n import tr


def full_text(value: str) -> str:
    """value, pretty-printed when it is a JSON object or list."""
    stripped = value.strip()
    if stripped[:1] in ("{", "["):
        try:
            parsed = json.loads(stripped)
        except ValueError:
            return value
        dumped = json.dumps(parsed, ensure_ascii=False, indent=2, sort_keys=True)
        return "\n".join(printable(line) for line in dumped.splitlines())  # dumps escapes \n in strings
    return value


def row_text(row: dict[str, Any], columns: Sequence[tuple[str, str]]) -> str:
    timing = (("timestamp_basis", "Timestamp basis"), ("timestamp_precision_ns", "Event time resolution"),
              ("source_precision_ns", "Source clock resolution"))
    shown = [*columns, *((key, label) for key, label in timing if key in row and key not in dict(columns))]
    return "\n\n".join(f"{tr(header)}:\n{full_text(cell(row, key))}" for key, header in shown)


def _viewer(text: str) -> QPlainTextEdit:
    view = QPlainTextEdit()
    view.setReadOnly(True)
    view.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
    view.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
    view.setPlainText(text)
    return view


class CellDialog(QDialog):
    def __init__(self, row: dict[str, Any], key: str, columns: Sequence[tuple[str, str]],
                 show_file: Callable[[], bool] | None = None, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        header = dict(columns).get(key, key)
        self.setWindowTitle(tr(header))
        self.cell_view = _viewer(full_text(cell(row, key)))
        self.row_view = _viewer(row_text(row, columns))
        self.tabs = QTabWidget()
        self.tabs.addTab(self.cell_view, tr(header))
        self.tabs.addTab(self.row_view, tr("Whole row"))
        self.note = QLabel("")
        self.note.setTextFormat(Qt.TextFormat.PlainText)
        self.note.setVisible(False)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        copy = QPushButton(tr("Copy"))
        copy.clicked.connect(self.copy)
        buttons.addButton(copy, QDialogButtonBox.ButtonRole.ActionRole)
        if show_file is not None:
            self.show_button = QPushButton(tr("Show file"))
            self.show_button.clicked.connect(lambda: self._show_file(show_file))
            buttons.addButton(self.show_button, QDialogButtonBox.ButtonRole.ActionRole)
        lay = QVBoxLayout(self)
        lay.addWidget(self.tabs)
        lay.addWidget(self.note)
        lay.addWidget(buttons)
        self.resize(640, 360)

    def copy(self) -> str:
        """Copies the selection of the visible tab, or all of it when nothing is selected."""
        view = self.tabs.currentWidget()
        assert isinstance(view, QPlainTextEdit)
        text = view.textCursor().selectedText().replace(" ", "\n") or view.toPlainText()
        QGuiApplication.clipboard().setText(text)
        return text

    def _show_file(self, show_file: Callable[[], bool]) -> None:
        if show_file():
            self.accept()
        else:
            self.note.setText(tr("The file is not in the opened volume."))
            self.note.setVisible(True)
