"""Read-only live preview; never uses provisional rows as case record IDs."""
from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QModelIndex, QPoint, QSortFilterProxyModel, Qt, QTimer
from PySide6.QtWidgets import (
    QAbstractItemView,
    QHBoxLayout,
    QHeaderView,
    QLineEdit,
    QMenu,
    QPushButton,
    QTableView,
    QVBoxLayout,
    QWidget,
    QWidgetAction,
)

from analizator.cli_output import printable
from analizator.gui.case_panel import label
from analizator.gui.casedata import matches
from analizator.gui.finding_filters import FindingFilters
from analizator.gui.finding_header import FindingHeader
from analizator.gui.finding_scope import MARKS, FindingScope, alert_eligible, file_type_eligible
from analizator.gui.i18n import tr
from analizator.gui.incident import severity_sort_key
from analizator.gui.tables import FilterTable, RowsModel
from analizator.scan_live import COLUMNS

_HEADER_FILTERS = {
    COLUMNS.index("severity"): "severity", COLUMNS.index("kind"): "kind",
    COLUMNS.index("path"): "path", COLUMNS.index("summary"): "details",
}


def _header_filter_menu(header: QHeaderView, column: int, filters: FindingFilters) -> None:
    scope = _HEADER_FILTERS.get(column)
    if scope is None:
        return
    menu = QMenu(header)
    menu.aboutToHide.connect(menu.deleteLater)
    position = header.viewport().mapToGlobal(QPoint(header.sectionViewportPosition(column), header.height()))
    if scope == "severity":
        menu.setObjectName("liveFindingSeverityFilter")
        for index in range(filters.severity.count()):
            choice = menu.addAction(filters.severity.itemText(index))
            choice.setData(filters.severity.itemData(index))
            choice.setCheckable(True)
            choice.setChecked(index == filters.severity.currentIndex())
            choice.triggered.connect(lambda _checked=False, index=index: filters.severity.setCurrentIndex(index))
        menu.popup(position)
        return
    if scope == "kind":
        menu.setObjectName("liveFindingKindFilter")
        active = filters.kind.currentData() or ""
        options = [("", tr("Any artifact type"))]
        options.extend((kind, kind.replace("&", "&&")) for kind in sorted(filters.live_kinds, key=str.casefold))
        for value, name in options:
            choice = menu.addAction(name)
            choice.setData(value)
            choice.setCheckable(True)
            choice.setChecked(value == active)
            choice.triggered.connect(lambda _checked=False, value=value: filters.set_kind_filter(value))
        menu.popup(position)
        return
    menu.setObjectName("liveFindingTextFilter")
    action = QWidgetAction(menu)
    panel = QWidget(menu)
    box = QVBoxLayout(panel)
    edit = QLineEdit(panel)
    description = tr("Any fragment of the path" if scope == "path" else "Any fragment of the finding details")
    edit.setAccessibleName(description)
    edit.setPlaceholderText(description)
    edit.setMinimumWidth(280)
    if filters.search_in.currentData() == scope:
        edit.setText(filters.host.filter.text())
    box.addWidget(edit)
    buttons = QHBoxLayout()
    buttons.addStretch(1)
    clear = QPushButton(tr("Clear"), panel)
    clear.setEnabled(bool(edit.text()))
    edit.textChanged.connect(lambda text: clear.setEnabled(bool(text)))
    apply = QPushButton(tr("Apply"), panel)
    buttons.addWidget(clear)
    buttons.addWidget(apply)
    box.addLayout(buttons)

    def commit(value: str) -> None:
        filters.set_text_filter(scope, value)
        menu.close()

    edit.returnPressed.connect(lambda: commit(edit.text()))
    apply.clicked.connect(lambda: commit(edit.text()))
    clear.clicked.connect(lambda: commit(""))
    action.setDefaultWidget(panel)
    menu.addAction(action)
    menu.popup(position)
    edit.setFocus()
    edit.selectAll()


class LiveFilter(QSortFilterProxyModel):
    def __init__(self, source: RowsModel, eligible: Callable[[dict[str, Any]], bool] | None, parent: QWidget) -> None:
        super().__init__(parent)
        self.source = source
        self.eligible = eligible
        self.scope = FindingScope()
        self.text = ""
        self.search_columns = self.scope.text_columns((*COLUMNS, "module", "detail", "review"))
        self.setSourceModel(source)
        self.setSortCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)

    def filterAcceptsRow(self, source_row: int, parent: QModelIndex) -> bool:  # noqa: N802
        row = self.source.rows[source_row]
        return ((self.eligible is None or self.eligible(row)) and self.scope.accepts(row)
                and (not self.text or matches(row, self.text, self.search_columns)))

    def headerData(self, section: int, orientation: Qt.Orientation,  # noqa: N802
                   role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        key = _HEADER_FILTERS.get(section) if orientation == Qt.Orientation.Horizontal else None
        original = super().headerData(section, orientation, role)
        if orientation == Qt.Orientation.Horizontal:
            if role == Qt.ItemDataRole.DisplayRole:
                if section == self.sortColumn():
                    original += " ↑" if self.sortOrder() == Qt.SortOrder.AscendingOrder else " ↓"
                if key is not None:
                    active = (bool(getattr(self.scope, key)) if key in {"severity", "kind"}
                              else self.scope.search_in == key and bool(self.text))
                    return f"{original} {'✓' if active else '▼'}"
            if role == Qt.ItemDataRole.ToolTipRole and key is not None:
                return tr("Click the column name to sort, or the triangle to filter")
        return original

    def lessThan(self, left: QModelIndex, right: QModelIndex) -> bool:  # noqa: N802
        if left.column() == COLUMNS.index("severity"):
            return severity_sort_key(self.source.rows[left.row()]) < severity_sort_key(self.source.rows[right.row()])
        return super().lessThan(left, right)

    def toggle_sort(self, column: int) -> None:
        descending = self.sortColumn() == column and self.sortOrder() == Qt.SortOrder.AscendingOrder
        self.sort(column, Qt.SortOrder.DescendingOrder if descending else Qt.SortOrder.AscendingOrder)
        self.headerDataChanged.emit(Qt.Orientation.Horizontal, 0, self.columnCount() - 1)

    def update_scope(self, scope: FindingScope, text: str) -> None:
        text = text.strip().lower()
        if (scope, text) == (self.scope, self.text):
            return
        self.beginFilterChange()
        self.scope, self.text = scope, text
        self.search_columns = scope.text_columns((*COLUMNS, "module", "detail", "review"))
        self.endFilterChange(QSortFilterProxyModel.Direction.Rows)
        self.headerDataChanged.emit(Qt.Orientation.Horizontal, min(_HEADER_FILTERS), max(_HEADER_FILTERS))


class LiveHitView:
    def __init__(self, artifacts: FilterTable, alerts: FilterTable, open_hit: Callable[[dict[str, Any]], None],
                 *, file_types: FilterTable | None = None) -> None:
        self.open_hit = open_hit
        headers = ("Severity", "Kind", "Path", "Detail")
        self.model = RowsModel([*zip(COLUMNS, map(tr, headers), strict=True), ("review", tr("Review marks"))])
        self.pending: list[dict[str, Any]] = []
        self.deep = False
        self.timer = QTimer(artifacts)
        self.timer.setSingleShot(True)
        self.timer.setInterval(80)
        self.timer.timeout.connect(self.flush)
        self.filters: list[FindingFilters] = []
        self.eligibility: list[Callable[[dict[str, Any]], bool] | None] = []
        self.panels = [self._pane(artifacts), self._pane(alerts, alert_eligible)]
        if file_types is not None:
            self.panels.append(self._pane(file_types, file_type_eligible))

    def _pane(self, host: FilterTable, eligible: Callable[[dict[str, Any]], bool] | None = None) -> QWidget:
        panel = QWidget(host)
        box = QVBoxLayout(panel)
        box.setContentsMargins(0, 0, 0, 0)
        heading = label()
        toolbar = QHBoxLayout()
        toolbar.addWidget(heading, 1)
        details = QPushButton(tr("Details and review"), panel)
        details.setEnabled(False)
        toolbar.addWidget(details)
        box.addLayout(toolbar)
        view = QTableView(panel)
        header = FindingHeader(view, _HEADER_FILTERS.__contains__)
        view.setHorizontalHeader(header)
        model = LiveFilter(self.model, eligible, view)
        view.setModel(model)

        def open_hit(index: QModelIndex) -> None:
            if not index.isValid():
                return
            source = model.mapToSource(index)
            self.open_hit(self.model.rows[source.row()])

        selection = view.selectionModel()
        selection.selectionChanged.connect(lambda: details.setEnabled(bool(selection.selectedRows())))
        model.modelReset.connect(lambda: details.setEnabled(False))
        view.doubleClicked.connect(open_hit)

        def open_selected() -> None:
            rows = selection.selectedRows()
            if rows:
                open_hit(rows[0])

        details.clicked.connect(open_selected)

        def update_count(*_args: object) -> None:
            count = model.rowCount()
            visible = self.model.rowCount() if eligible is None else eligible_count
            heading.setText(tr("Live findings: {} of {} (preview; saved results below)").format(count, visible))

        eligible_count = 0

        def added(_parent: QModelIndex, first: int, last: int) -> None:
            nonlocal eligible_count
            if eligible is not None:
                eligible_count += sum(eligible(self.model.rows[i]) for i in range(first, last + 1))
            update_count()

        def reset() -> None:
            nonlocal eligible_count
            eligible_count = sum(map(eligible, self.model.rows)) if eligible is not None else 0
            update_count()

        self.model.rowsInserted.connect(added)
        self.model.modelReset.connect(reset)

        model.rowsInserted.connect(update_count)
        model.rowsRemoved.connect(update_count)
        model.modelReset.connect(update_count)
        update_count()
        view.verticalHeader().hide()
        view.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        view.horizontalHeader().setStretchLastSection(True)
        view.setColumnWidth(0, 94)
        view.setColumnWidth(1, 150)
        view.setColumnWidth(2, 400)
        view.setColumnWidth(3, 250)
        view.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        view.setTextElideMode(Qt.TextElideMode.ElideMiddle)
        box.addWidget(view)
        host.box.insertWidget(0, panel, 1)
        host.box.setStretchFactor(host.view, 1)
        bar = FindingFilters(host, eligible is alert_eligible, model.update_scope)
        self.filters.append(bar)
        self.eligibility.append(eligible)
        header.sectionClicked.connect(model.toggle_sort)
        header.filter_clicked.connect(lambda column: _header_filter_menu(header, column, bar))
        panel.hide()
        return panel

    def start(self, *, deep: bool = False) -> None:
        self.stop()
        self.deep = deep
        for panel in self.panels:
            panel.show()

    def stop(self) -> None:
        self.deep = False
        self.timer.stop()
        self.pending.clear()
        self.model.set_rows([])
        for bar in self.filters:
            bar.clear_live()
        for panel in self.panels:
            panel.hide()

    def receive(self, event: str | list[str]) -> None:
        if event == "rollback":
            self.timer.stop()
            self.pending.clear()
            self.model.set_rows([])
            for bar in self.filters:
                bar.clear_live()
        elif isinstance(event, list):
            row = dict(zip(COLUMNS, map(printable, event[:4]), strict=True))
            self.pending.append({**row, "module": printable(event[4]), "review_key": event[5], "detail": event[6],
                                 "_deep_signature": self.deep})
            if len(self.pending) >= 512:
                self.flush()
            elif not self.timer.isActive():
                self.timer.start()

    def marked(self, row: dict[str, Any], flags: tuple[str, ...]) -> None:
        row["_review_flags"] = flags
        row["review"] = " · ".join(tr(MARKS[name]) for name in flags)
        for i, current in enumerate(self.model.rows):
            if current is row:
                index = self.model.index(i, self.model.columnCount() - 1)
                self.model.dataChanged.emit(index, index)
                break

    def flush(self) -> None:
        if self.pending:
            self.model.append_rows(self.pending)
            for bar, eligible in zip(self.filters, self.eligibility, strict=True):
                bar.append_live(self.pending if eligible is None else filter(eligible, self.pending))
            self.pending.clear()
