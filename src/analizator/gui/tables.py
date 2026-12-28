# FILE: src/analizator/gui/tables.py
"""Filterable read-only table over a list of row dicts (artifacts, timeline, annotations; T-040b).

T-040i: headers offer Excel-style filters; finding tables split sort and filter into separate
click targets. Double-clicking a cell calls `opener(row, key)`, by default a window with the full cell text (gui/cell_dialog.py).

QTableView + a list model: millions of timeline rows stay cheap (only visible cells are drawn).
Cells are returned as plain strings for DisplayRole, so Qt never interprets markup.
"""
from collections.abc import Callable, Sequence
from typing import Any

from PySide6.QtCore import (
    QAbstractTableModel,
    QModelIndex,
    QPersistentModelIndex,
    QPoint,
    Qt,
    QTimer,
    Signal,
)
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from analizator.gui.attack_help import tooltip
from analizator.gui.casedata import matches
from analizator.gui.cell_dialog import CellDialog
from analizator.gui.column_filter import ColumnFilters, sort_rows
from analizator.gui.filter_popup import FilterPopup, evidence_tooltip
from analizator.gui.finding_header import FindingHeader
from analizator.gui.finding_scope import FindingScope
from analizator.gui.i18n import tr
from analizator.gui.incident import severity_sort_key
from analizator.gui.inspect_tools import enable_copy

Index = QModelIndex | QPersistentModelIndex
_ROOT = QModelIndex()
RAW_CELL = Qt.ItemDataRole.UserRole + 10


class RowsModel(QAbstractTableModel):
    def __init__(self, columns: Sequence[tuple[str, str]]) -> None:
        super().__init__()
        self.columns = list(columns)  # (key, header)
        self.rows: list[dict[str, Any]] = []
        self.filters = ColumnFilters()
        self.split_header = False
        self.summarize_details = False
        self.order: tuple[str, bool] | None = None  # (column key, descending); `sort` is Qt's

    def set_rows(self, rows: list[dict[str, Any]]) -> None:
        self.beginResetModel()
        self.rows = rows
        self.endResetModel()

    def append_rows(self, rows: list[dict[str, Any]]) -> None:
        if rows:
            start = len(self.rows)
            self.beginInsertRows(_ROOT, start, start + len(rows) - 1)
            self.rows.extend(rows)
            self.endInsertRows()

    def rowCount(self, parent: Index = _ROOT) -> int:  # noqa: N802 - Qt naming
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent: Index = _ROOT) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(self.columns)

    def data(self, index: Index, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if role in (Qt.ItemDataRole.DisplayRole, Qt.ItemDataRole.ToolTipRole, RAW_CELL) and index.isValid():
            row, key = self.rows[index.row()], self.columns[index.column()][0]
            text = str(row.get(key, ""))
            if role == RAW_CELL:
                return text
            if self.summarize_details and key == "detail" and text.lstrip().startswith(("{", "[")):
                text = row.get("summary") or tr("Open details")
            if self.summarize_details and role == Qt.ItemDataRole.DisplayRole and key == "time" and "T" in text:
                text = text.split(".", 1)[0].replace("T", " ", 1)
            if role == Qt.ItemDataRole.ToolTipRole and key == "attack":
                return tooltip(text)
            return text if role == Qt.ItemDataRole.DisplayRole else evidence_tooltip(text[:2000])
        return None

    def headerData(self, section: int, orientation: Qt.Orientation,  # noqa: N802
                   role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if orientation != Qt.Orientation.Horizontal:
            return None
        key = self.columns[section][0]
        on = self.filters.active(key)
        if role == Qt.ItemDataRole.DisplayRole:
            arrow = "" if self.order is None or self.order[0] != key else (" \u2193" if self.order[1] else " \u2191")
            return tr(self.columns[section][1]) + arrow + (" ✓" if on and self.split_header else " ▼" if on else "")
        if role == Qt.ItemDataRole.FontRole and on:
            font = QFont()
            font.setBold(True)
            return font
        if role == Qt.ItemDataRole.ToolTipRole:
            if self.split_header:
                return tr("Click the column name to sort, or the triangle to filter")
            return tr("Click to sort or filter by values; double-click a cell to see all of it")
        return None


class FilterTable(QWidget):
    rows_set = Signal()

    def __init__(self, columns: Sequence[tuple[str, str]], parent: QWidget | None = None,
                 *, split_header: bool = False) -> None:
        super().__init__(parent)
        self.all_rows: list[dict[str, Any]] = []
        self.finding_scope = FindingScope()
        self.predicate: Callable[[dict[str, Any]], bool] | None = None  # extra filter, e.g. time range
        self.sort_by: dict[str, str] = {"time": "ts_ns"}  # column -> raw value it sorts by
        self.opener: Callable[[dict[str, Any], str], None] | None = None  # double click; None = text window
        self.model = RowsModel(columns)
        self.model.split_header = split_header
        self.view = QTableView()
        if split_header:
            self.view.setHorizontalHeader(FindingHeader(self.view, lambda _column: True))
        self.view.setModel(self.model)
        enable_copy(self.view, RAW_CELL)
        self.view.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.view.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.view.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.view.setWordWrap(False)
        self.view.setAlternatingRowColors(True)
        self.view.setSortingEnabled(False)
        self.view.horizontalHeader().setStretchLastSection(True)
        self.view.verticalHeader().setVisible(False)
        self.view.horizontalHeader().setSectionsClickable(True)
        header = self.view.horizontalHeader()
        if isinstance(header, FindingHeader):
            header.sectionClicked.connect(self.toggle_sort)
            header.filter_clicked.connect(self.column_filter_dialog)
        else:
            header.sectionClicked.connect(self.column_filter_dialog)
        self.view.doubleClicked.connect(self._double_clicked)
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
        self._secondary: frozenset[str] = frozenset()
        self.more_columns: QCheckBox | None = None
        top = QHBoxLayout()
        top.setContentsMargins(0, 0, 0, 0)
        self.clear_filters = QPushButton(tr("Clear column filters"))
        self.clear_filters.clicked.connect(self.clear_column_filters)
        self.clear_filters.setVisible(False)
        top.addWidget(self.filter, 1)
        top.addWidget(self.clear_filters)
        top.addWidget(self.count)
        copy = QPushButton(tr("Copy cell"))
        copy.clicked.connect(self.copy_cell)
        top.addWidget(copy)
        detail_column = next((i for i, (key, _) in enumerate(columns) if key == "detail"), None)
        if detail_column is not None:
            self.detail_button = QPushButton(tr("Detail"))
            self.detail_button.setEnabled(False)
            selection = self.view.selectionModel()
            selection.selectionChanged.connect(
                lambda: self.detail_button.setEnabled(bool(selection.selectedRows())))
            self.model.modelReset.connect(lambda: self.detail_button.setEnabled(False))

            def inspect() -> None:
                rows = selection.selectedRows()
                if rows:
                    self.open_cell(rows[0].row(), detail_column)

            self.detail_button.clicked.connect(inspect)
            top.addWidget(self.detail_button)
        self.toolbar = top  # owners add their own controls (time zone, buttons)
        lay = self.box = QVBoxLayout(self)  # owners may insert rows above the table
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addLayout(top)
        lay.addWidget(self.view)

    def compact(self, secondary: tuple[str, ...]) -> None:
        self._secondary = frozenset(secondary)
        self.model.summarize_details = True
        self.more_columns = QCheckBox(tr("More columns"))
        self.more_columns.toggled.connect(self._compact_columns)
        self.toolbar.addWidget(self.more_columns)
        self._compact_columns()

    def _compact_columns(self) -> None:
        if self.more_columns is not None:
            expanded = self.more_columns.isChecked()
            for column, (key, _) in enumerate(self.model.columns):
                self.view.setColumnHidden(column, key in self._secondary
                                          and not (expanded or self.model.filters.active(key)))

    def set_rows(self, rows: list[dict[str, Any]]) -> None:
        self.all_rows = rows
        self.apply()
        self.rows_set.emit()

    def text_search_columns(self) -> tuple[str, ...]:
        return self.finding_scope.text_columns(key for key, _ in self.model.columns)

    def base_rows(self) -> list[dict[str, Any]]:
        """Rows passing the text and extra filters, before the column filters."""
        text = self.filter.text()
        shown = self.all_rows
        if self.finding_scope.metadata():
            shown = [r for r in shown if self.finding_scope.accepts(r)]
        if text.strip():
            keys = self.text_search_columns()
            shown = [r for r in shown if matches(r, text, keys)]
        if self.predicate is not None:
            shown = [r for r in shown if self.predicate(r)]
        return shown

    def apply(self) -> None:
        shown = self.model.filters.apply(self.base_rows())
        if self.model.order is not None:
            key, desc = self.model.order
            if self.model.split_header and key in {"severity", "alert_level"}:
                shown.sort(key=severity_sort_key, reverse=desc)
            else:
                shown = sort_rows(shown, key, desc, self.sort_by.get(key))
        self.model.set_rows(shown)
        self._compact_columns()
        self.clear_filters.setVisible(bool(self.model.filters))
        if len(shown) <= 5000:  # sizing reads every row
            self.view.resizeColumnsToContents()
            for c in range(self.model.columnCount()):
                self.view.setColumnWidth(c, min(self.view.columnWidth(c), 420))
        self.count.setText(f"{len(shown)} / {len(self.all_rows)}")

    def copy_cell(self) -> None:
        from PySide6.QtWidgets import QApplication

        index = self.view.currentIndex()
        if index.isValid():
            QApplication.clipboard().setText(str(index.data(RAW_CELL) or ""))

    def selected(self) -> dict[str, Any] | None:
        rows = self.view.selectionModel().selectedRows()
        return self.model.rows[rows[0].row()] if rows else None

    # -- column filters (T-040i) -----------------------------------------------------------------
    def set_column_filter(self, key: str, values: frozenset[str] | None) -> None:
        self.model.filters.set(key, values)
        self.apply()
        self.model.headerDataChanged.emit(Qt.Orientation.Horizontal, 0, self.model.columnCount() - 1)

    def toggle_sort(self, column: int) -> None:
        key = self.model.columns[column][0]
        self.sort_column(key, self.model.order == (key, False))

    def sort_column(self, key: str, descending: bool = False) -> None:
        self.model.order = (key, descending)
        self.apply()
        self.model.headerDataChanged.emit(Qt.Orientation.Horizontal, 0, self.model.columnCount() - 1)

    def clear_column_filters(self) -> None:
        self.model.filters.clear()
        self.apply()
        self.model.headerDataChanged.emit(Qt.Orientation.Horizontal, 0, self.model.columnCount() - 1)

    def filter_popup(self, column: int) -> FilterPopup:
        key, header = self.model.columns[column]
        choices = self.model.filters.choices(self.base_rows(), key)
        return FilterPopup(tr(header), choices, self.model.filters.allowed.get(key), self)

    def column_filter_dialog(self, column: int) -> None:
        popup = self.filter_popup(column)
        head = self.view.horizontalHeader()
        popup.move(head.mapToGlobal(QPoint(head.sectionViewportPosition(column), head.height())))
        if popup.exec():
            key = self.model.columns[column][0]
            if popup.sort is not None:
                self.sort_column(key, popup.sort)
            else:
                self.set_column_filter(key, popup.selection())

    # -- double click ---------------------------------------------------------------------------
    def _double_clicked(self, index: QModelIndex) -> None:
        if index.isValid():
            self.open_cell(index.row(), index.column())

    def open_cell(self, row: int, column: int) -> None:
        data, key = self.model.rows[row], self.model.columns[column][0]
        if self.opener is not None:
            self.opener(data, key)
        else:
            self.show_text(data, key)

    def show_text(self, row: dict[str, Any], key: str,
                  show_file: Callable[[], bool] | None = None, *, source: dict[str, Any] | None = None) -> CellDialog:
        dialog = CellDialog(row, key, self.model.columns, show_file, self, source=source)
        dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        dialog.show()
        return dialog
