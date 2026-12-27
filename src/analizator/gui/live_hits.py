"""Read-only live preview; never uses provisional rows as case record IDs."""
from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QModelIndex, QRegularExpression, QSortFilterProxyModel, Qt, QTimer
from PySide6.QtWidgets import (
    QAbstractItemView,
    QHBoxLayout,
    QHeaderView,
    QPushButton,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from analizator.cli_output import printable
from analizator.gui.case_panel import label
from analizator.gui.i18n import tr
from analizator.gui.tables import FilterTable, RowsModel
from analizator.scan_live import COLUMNS


class LiveHitView:
    def __init__(self, artifacts: FilterTable, alerts: FilterTable, open_hit: Callable[[dict[str, Any]], None]) -> None:
        self.open_hit = open_hit
        headers = ("Severity", "Kind", "Path", "Detail")
        self.model = RowsModel([*zip(COLUMNS, map(tr, headers), strict=True), ("review", tr("Review marks"))])
        self.pending: list[dict[str, Any]] = []
        self.timer = QTimer(artifacts)
        self.timer.setSingleShot(True)
        self.timer.setInterval(80)
        self.timer.timeout.connect(self.flush)
        self.panels = [self._pane(artifacts, False), self._pane(alerts, True)]

    def _pane(self, host: FilterTable, only_alerts: bool) -> QWidget:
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
        model: QSortFilterProxyModel | RowsModel
        if only_alerts:
            proxy = QSortFilterProxyModel(view)
            proxy.setSourceModel(self.model)
            proxy.setFilterKeyColumn(0)
            proxy.setFilterRegularExpression(QRegularExpression(r"^(critical|high|medium)$",
                                                               QRegularExpression.PatternOption.CaseInsensitiveOption))
            model = proxy
        else:
            model = self.model
        view.setModel(model)

        def open_hit(index: QModelIndex) -> None:
            if not index.isValid():
                return
            source = model.mapToSource(index) if isinstance(model, QSortFilterProxyModel) else index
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
            heading.setText(tr("Live findings: {} (preview; saved results below)").format(model.rowCount()))

        model.rowsInserted.connect(update_count)
        model.rowsRemoved.connect(update_count)
        model.modelReset.connect(update_count)
        update_count()
        view.verticalHeader().hide()
        view.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        view.horizontalHeader().setStretchLastSection(True)
        view.setColumnWidth(0, 72)
        view.setColumnWidth(1, 150)
        view.setColumnWidth(2, 400)
        view.setColumnWidth(3, 250)
        view.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        view.setTextElideMode(Qt.TextElideMode.ElideMiddle)
        box.addWidget(view)
        host.box.insertWidget(0, panel, 1)
        host.box.setStretchFactor(host.view, 1)
        panel.hide()
        return panel

    def start(self) -> None:
        self.stop()
        for panel in self.panels:
            panel.show()

    def stop(self) -> None:
        self.timer.stop()
        self.pending.clear()
        self.model.set_rows([])
        for panel in self.panels:
            panel.hide()

    def receive(self, event: str | list[str]) -> None:
        if event == "rollback":
            self.timer.stop()
            self.pending.clear()
            self.model.set_rows([])
        elif isinstance(event, list):
            row = dict(zip(COLUMNS, map(printable, event[:4]), strict=True))
            self.pending.append({**row, "module": printable(event[4]), "review_key": event[5], "detail": event[6]})
            if len(self.pending) >= 512:
                self.flush()
            elif not self.timer.isActive():
                self.timer.start()

    def marked(self, row: dict[str, Any], labels: list[str]) -> None:
        row["review"] = " · ".join(labels)
        for i, current in enumerate(self.model.rows):
            if current is row:
                index = self.model.index(i, self.model.columnCount() - 1)
                self.model.dataChanged.emit(index, index)
                break

    def flush(self) -> None:
        if self.pending:
            self.model.append_rows(self.pending)
            self.pending.clear()
