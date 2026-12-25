"""Two linked tables: select a shared value to inspect the records and matching fields."""
from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QLabel, QPushButton, QSplitter

from analizator.detect.rule_aliases import RuleAliases, read_aliases
from analizator.gui.dialogs import message, pick_open
from analizator.gui.i18n import tr
from analizator.gui.incident import Row
from analizator.gui.relations import cached_correlate
from analizator.gui.tables import FilterTable


class Relations(QSplitter):
    locate = Signal(object)
    evidence_requested = Signal(object)

    def __init__(self) -> None:
        super().__init__(Qt.Orientation.Vertical)
        self.groups = FilterTable([("reason", "Match by"), ("value", "Value"), ("scope", "Scope"),
                                   ("count", "Artifacts"), ("sources", "Source types"),
                                   ("severity", "Highest severity"), ("first", "First dated event")])
        self.members = FilterTable([("id", "ID"), ("field", "Matching field"), ("time", "Time"),
                                    ("severity", "Severity"), ("source_type", "Source"),
                                    ("evtx_record_status", "EVTX record status"), ("path", "Path"),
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
        self.evidence = QPushButton(tr("Show source evidence"))
        self.evidence.setEnabled(False)
        self.evidence.clicked.connect(self._evidence)
        self.members.toolbar.addWidget(self.evidence)
        self.groups.view.selectionModel().selectionChanged.connect(self._group)
        self.groups.model.modelReset.connect(self._group)
        self.members.view.selectionModel().selectionChanged.connect(self._selection)
        self.members.model.modelReset.connect(self._selection)
        self.directory: Path | None = None
        self.pending: list[Row] | None = None
        self._rows: list[Row] = []
        self._aliases: RuleAliases = {}
        self.load_aliases = QPushButton(tr("Load rule aliases…"))
        self.load_aliases.setEnabled(False)
        self.clear_aliases = QPushButton(tr("Clear rule aliases"))
        self.clear_aliases.setEnabled(False)
        self.load_aliases.clicked.connect(self._load_aliases)
        self.clear_aliases.clicked.connect(self._clear_aliases)
        self.groups.toolbar.addWidget(self.load_aliases)
        self.groups.toolbar.addWidget(self.clear_aliases)

    def set_case_directory(self, directory: Path | None) -> None:
        if self.directory != directory:
            self._aliases = {}
            self.clear_aliases.setEnabled(False)
        self.directory = directory
        self.load_aliases.setEnabled(directory is not None)

    def _load_aliases(self) -> None:
        if self.directory is None:
            return
        path = pick_open(self, tr("Load rule aliases…"), "JSON (*.json)")
        if not path:
            return
        try:
            aliases = read_aliases(Path(path))
        except (OSError, ValueError) as exc:
            message(self, f"{tr('Could not load rule aliases')}: {exc}")
            return
        self._aliases = aliases
        self.clear_aliases.setEnabled(True)
        self.refresh(self._rows)

    def _clear_aliases(self) -> None:
        self._aliases = {}
        self.clear_aliases.setEnabled(False)
        self.refresh(self._rows)

    def refresh(self, rows: list[Row] | None = None) -> None:
        if rows is None:
            super().refresh()
            return
        self._rows = rows
        self.pending = rows
        self.groups.set_rows([])
        self.members.set_rows([])
        if self.isVisible():
            self.populate()

    def populate(self) -> None:
        if self.pending is not None:
            self.groups.set_rows(cached_correlate(self.pending, self.directory, self._aliases))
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
        self.evidence.setEnabled(selected is not None and
                                 (selected.get("module"), selected.get("kind")) == ("windows.evtx", "evtx_event"))

    def _evidence(self) -> None:
        selected = self.members.selected()
        if selected and (selected.get("module"), selected.get("kind")) == ("windows.evtx", "evtx_event"):
            self.evidence_requested.emit(selected)

    def _jump(self) -> None:
        selected = self.members.selected()
        if selected and selected["ts_ns"] is not None:
            self.locate.emit(selected["id"])
