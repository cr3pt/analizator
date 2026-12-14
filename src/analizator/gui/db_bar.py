# FILE: src/analizator/gui/db_bar.py
"""Database browser bar of the preview tab (T-051a): row pages and the analyst's SELECT.

Shown only when a preview carries a `cursor` block (SQLite, SQL dumps). The query runs in the
sandboxed worker on an in-memory copy under a read-only authorizer; here it is only text.
"""
from typing import Any

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QHBoxLayout, QLabel, QLineEdit, QPushButton, QVBoxLayout, QWidget

from analizator.gui.i18n import tr

PAGE_ROWS = 1000  # preview.sqlite_browse.PAGE_ROWS (the parent does not import decoders)


def _quote(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


class DbBar(QWidget):
    """browse(offset, query): the user asked for other rows or ran / cleared a query."""

    browse = Signal(int, str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.query_edit = QLineEdit()
        self.run_btn, self.clear_btn = QPushButton(tr("Run query")), QPushButton(tr("Show table"))
        self.prev_btn, self.next_btn = QPushButton(tr("Previous rows")), QPushButton(tr("Next rows"))
        self.rows_label = QLabel()
        self.rows_label.setTextFormat(Qt.TextFormat.PlainText)
        top, bottom = QHBoxLayout(), QHBoxLayout()
        caption = QLabel(tr("SQL (read-only):"))
        caption.setTextFormat(Qt.TextFormat.PlainText)
        top.addWidget(caption)
        top.addWidget(self.query_edit, 1)
        top.addWidget(self.run_btn)
        top.addWidget(self.clear_btn)
        bottom.addWidget(self.rows_label, 1)
        bottom.addWidget(self.prev_btn)
        bottom.addWidget(self.next_btn)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addLayout(top)
        layout.addLayout(bottom)
        self.offset, self.query = 0, ""
        self.run_btn.clicked.connect(self._run)
        self.query_edit.returnPressed.connect(self._run)
        self.clear_btn.clicked.connect(lambda: self.browse.emit(0, ""))
        self.prev_btn.clicked.connect(lambda: self.browse.emit(max(0, self.offset - PAGE_ROWS), self.query))
        self.next_btn.clicked.connect(lambda: self.browse.emit(self.offset + PAGE_ROWS, self.query))
        self.setVisible(False)

    def _run(self) -> None:
        self.browse.emit(0, self.query_edit.text().strip())

    def show_cursor(self, block: dict[str, Any]) -> None:
        self.offset, self.query = block["offset"], block["query"]
        if self.query:
            self.query_edit.setText(self.query)
        else:
            self.query_edit.clear()
            self.query_edit.setPlaceholderText(f"SELECT * FROM {_quote(block['table'])} WHERE ..."
                                               if block["table"] else "SELECT ...")
        first, last = block["offset"] + 1, block["offset"] + block["count"]
        total = "?" if block["total"] < 0 else str(block["total"])
        what = tr("Query result") if self.query else tr("Rows")
        self.rows_label.setText(f"{what}: {first if block['count'] else 0}–{last} / {total}")
        self.prev_btn.setEnabled(block["offset"] > 0)
        self.next_btn.setEnabled(block["more"])
        self.clear_btn.setEnabled(bool(self.query))
        self.setVisible(True)

    def reset(self) -> None:
        self.offset, self.query = 0, ""
        self.setVisible(False)
