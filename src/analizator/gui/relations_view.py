"""Two linked tables: select a shared value to inspect the records and matching fields."""
from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QLabel, QPushButton, QSplitter

from analizator.gui.i18n import tr
from analizator.gui.incident import Row
from analizator.gui.relations import cached_correlate
from analizator.gui.tables import FilterTable


class Relations(QSplitter):
    locate = Signal(object)

    def __init__(self) -> None:
        super().__init__(Qt.Orientation.Vertical)
        self.groups = FilterTable([("reason", "Match by"), ("value", "Value"), ("scope", "Scope"),
                                   ("count", "Artifacts"), ("sources", "Source types"),
                                   ("severity", "Highest severity"), ("first", "First dated event")])
        self.members = FilterTable([("id", "ID"), ("field", "Matching field"), ("time", "Time"),
                                    ("severity", "Severity"), ("source_type", "Source"), ("path", "Path"),
                                    ("detail", "Detail")])
        note = QLabel(tr("CORRELATION_NOTE"))
        note.setTextFormat(Qt.TextFormat.PlainText)
        note.setWordWrap(True)
        self.groups.box.insertWidget(0, note)
        self.addWidget(self.groups)
        self.addWidget(self.members)
        self.jump = QPushButton(tr("Show on timeline"))
        self.jump.setEnabled(False)
        self.jump.clicked.connect(self._jump)
        self.members.toolbar.addWidget(self.jump)
        self.groups.view.selectionModel().selectionChanged.connect(self._group)
        self.groups.model.modelReset.connect(self._group)
        self.members.view.selectionModel().selectionChanged.connect(self._selection)
        self.members.model.modelReset.connect(self._selection)
        self.directory: Path | None = None
        self.pending: list[Row] | None = None

    def refresh(self, rows: list[Row] | None = None) -> None:
        if rows is None:
            super().refresh()
            return
        self.pending = rows
        self.groups.set_rows([])
        self.members.set_rows([])
        if self.isVisible():
            self.populate()

    def populate(self) -> None:
        if self.pending is not None:
            self.groups.set_rows(cached_correlate(self.pending, self.directory))
            self.pending = None
            if self.groups.model.rowCount():
                self.groups.view.selectRow(0)

    def _group(self) -> None:
        group = self.groups.selected()
        self.members.set_rows([{**art, "field": field, "source_type": source}
                               for art, field, source in group["matches"]] if group else [])

    def _selection(self) -> None:
        selected = self.members.selected()
        self.jump.setEnabled(selected is not None and selected["ts_ns"] is not None)

    def _jump(self) -> None:
        selected = self.members.selected()
        if selected and selected["ts_ns"] is not None:
            self.locate.emit(selected["id"])
