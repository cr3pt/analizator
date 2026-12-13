# FILE: src/analizator/gui/tables.py
"""Filterable read-only table over a list of row dicts (artifacts, timeline, annotations; T-040b).

QTableView + a list model: millions of timeline rows stay cheap (only visible cells are drawn).
Cells are returned as plain strings for DisplayRole, so Qt never interprets markup.
"""
from collections.abc import Callable, Sequence
from typing import Any

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QPersistentModelIndex, Qt, QTimer
from PySide6.QtWidgets import (
    QAbstractItemView,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from analizator.gui.casedata import matches
from analizator.gui.i18n import tr

Index = QModelIndex | QPersistentModelIndex
_ROOT = QModelIndex()


class RowsModel(QAbstractTableModel):
    def __init__(self, columns: Sequence[tuple[str, str]]) -> None:
        super().__init__()
        self.columns = list(columns)  # (key, header)
        self.rows: list[dict[str, Any]] = []

    def set_rows(self, rows: list[dict[str, Any]]) -> None:
        self.beginResetModel()
        self.rows = rows
        self.endResetModel()

    def rowCount(self, parent: Index = _ROOT) -> int:  # noqa: N802 - Qt naming
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent: Index = _ROOT) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(self.columns)

    def data(self, index: Index, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if role in (Qt.ItemDataRole.DisplayRole, Qt.ItemDataRole.ToolTipRole) and index.isValid():
            text = str(self.rows[index.row()].get(self.columns[index.column()][0], ""))
            return text if role == Qt.ItemDataRole.DisplayRole else text[:2000]
        return None

    def headerData(self, section: int, orientation: Qt.Orientation,  # noqa: N802
                   role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal:
            return tr(self.columns[section][1])
        return None


class FilterTable(QWidget):
    def __init__(self, columns: Sequence[tuple[str, str]], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.all_rows: list[dict[str, Any]] = []
        self.predicate: Callable[[dict[str, Any]], bool] | None = None  # extra filter, e.g. time range
        self.model = RowsModel(columns)
        self.view = QTableView()
        self.view.setModel(self.model)
        self.view.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.view.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.view.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.view.setWordWrap(False)
        self.view.setAlternatingRowColors(True)
        self.view.setSortingEnabled(False)
        self.view.horizontalHeader().setStretchLastSection(True)
        self.view.verticalHeader().setVisible(False)
        self.filter = QLineEdit()
        self.filter.setPlaceholderText(tr("Filter (text in any column)"))
        self.filter.setClearButtonEnabled(True)
        self._debounce = QTimer(self)
        self._debounce.setSingleShot(True)
        self._debounce.setInterval(250)
        self._debounce.timeout.connect(self.apply)
        self.filter.textChanged.connect(lambda _t: self._debounce.start())
        self.count = QLabel("")
        self.count.setTextFormat(Qt.TextFormat.PlainText)
        top = QHBoxLayout()
        top.setContentsMargins(0, 0, 0, 0)
        top.addWidget(self.filter, 1)
        top.addWidget(self.count)
        self.toolbar = top  # owners add their own controls (time zone, buttons)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addLayout(top)
        lay.addWidget(self.view)

    def set_rows(self, rows: list[dict[str, Any]]) -> None:
        self.all_rows = rows
        self.apply()

    def apply(self) -> None:
        keys = [k for k, _ in self.model.columns]
        text = self.filter.text()
        shown = [r for r in self.all_rows if matches(r, text, keys)] if text.strip() else self.all_rows
        if self.predicate is not None:
            shown = [r for r in shown if self.predicate(r)]
        self.model.set_rows(shown)
        if len(shown) <= 5000:  # sizing reads every row
            self.view.resizeColumnsToContents()
            for c in range(self.model.columnCount()):
                self.view.setColumnWidth(c, min(self.view.columnWidth(c), 420))
        self.count.setText(f"{len(shown)} / {len(self.all_rows)}")

    def selected(self) -> dict[str, Any] | None:
        rows = self.view.selectionModel().selectedRows()
        return self.model.rows[rows[0].row()] if rows else None
