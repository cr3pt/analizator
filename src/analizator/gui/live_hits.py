"""Read-only live preview; never uses provisional rows as case record IDs."""
from typing import Any

from PySide6.QtCore import QRegularExpression, QSortFilterProxyModel, Qt, QTimer
from PySide6.QtWidgets import QAbstractItemView, QHeaderView, QTableView, QVBoxLayout, QWidget

from analizator.cli_output import printable
from analizator.gui.case_panel import label
from analizator.gui.i18n import tr
from analizator.gui.tables import FilterTable, RowsModel
from analizator.scan_live import COLUMNS


class LiveHitView:
    def __init__(self, artifacts: FilterTable, alerts: FilterTable) -> None:
        headers = ("Severity", "Kind", "Path", "Detail")
        self.model = RowsModel(list(zip(COLUMNS, map(tr, headers), strict=True)))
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
        box.addWidget(heading)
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
        view.setColumnWidth(2, 360)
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
            self.pending.append(dict(zip(COLUMNS, map(printable, event), strict=True)))
            if len(self.pending) >= 512:
                self.flush()
            elif not self.timer.isActive():
                self.timer.start()

    def flush(self) -> None:
        if self.pending:
            self.model.append_rows(self.pending)
            self.pending.clear()
