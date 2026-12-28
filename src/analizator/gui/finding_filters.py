"""One visible filter bar controls both lists in a findings tab."""
from collections.abc import Callable, Iterable
from typing import Any

from PySide6.QtCore import QSignalBlocker, QTimer
from PySide6.QtWidgets import QComboBox, QHBoxLayout, QPushButton, QWidget

from analizator.gui.finding_scope import MARKS, FindingScope, finding_stage
from analizator.gui.i18n import tr
from analizator.gui.incident import LEVELS
from analizator.gui.scan_progress import stage_label
from analizator.gui.tables import FilterTable


class FindingFilters(QWidget):
    def __init__(self, host: FilterTable, only_alerts: bool,
                 on_live: Callable[[FindingScope, str], None]) -> None:
        super().__init__(host)
        self.host = host
        self.on_live = on_live
        self.live_kinds: set[str] = set()
        self.saved_kinds: set[str] = set()
        self.live_stages: set[str] = set()
        self.saved_stages: set[str] = set()
        self.search_in = self._combo("Search all fields", "Finding text search scope")
        self.search_in.addItem(tr("Search paths"), "path")
        self.search_in.addItem(tr("Search finding details"), "details")
        self.severity = self._combo("Any severity", "Severity")
        self.kind = self._combo("Any artifact type", "Kind")
        self.stage = self._combo("Any scan stage", "Scan stage or source")
        self.stage.setToolTip(tr("Scan stage or source"))
        self.mark = self._combo("Any review mark", "Review marks")
        for value in LEVELS[:3] if only_alerts else LEVELS:
            self.severity.addItem(tr(value.title()), value)
        for value, name in MARKS.items():
            self.mark.addItem(tr(name), value)

        bar = QHBoxLayout(self)
        bar.setContentsMargins(0, 0, 0, 0)
        host.toolbar.removeWidget(host.filter)
        host.filter.setPlaceholderText(tr("Search findings by name, path or details"))
        bar.addWidget(host.filter, 1)
        for combo in (self.search_in, self.severity, self.kind, self.stage, self.mark):
            bar.addWidget(combo)
            combo.currentIndexChanged.connect(self._apply)
        clear = QPushButton(tr("Clear finding filters"))
        clear.clicked.connect(self.reset)
        bar.addWidget(clear)
        host.box.insertWidget(0, self)

        self.typing = QTimer(self)
        self.typing.setSingleShot(True)
        self.typing.setInterval(160)
        self.typing.timeout.connect(self._live)
        host.filter.textChanged.connect(lambda: self.typing.start())
        host.rows_set.connect(self._saved_rows)
        self._saved_rows()

    def _combo(self, title: str, accessible: str) -> QComboBox:
        box = QComboBox(self)
        box.addItem(tr(title), "")
        box.setAccessibleName(tr(accessible))
        box.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        box.setMinimumContentsLength(12)
        box.setMaximumWidth(250)
        return box

    @staticmethod
    def _kinds(rows: Iterable[dict[str, Any]]) -> set[str]:
        return {value for row in rows if isinstance(value := row.get("kind"), str) and value}

    def _saved_rows(self) -> None:
        self.saved_kinds = self._kinds(self.host.all_rows)
        self.saved_stages = {stage for row in self.host.all_rows if (stage := finding_stage(row))}
        self._load_choices()

    def append_live(self, rows: Iterable[dict[str, Any]]) -> None:
        kinds, stages = set(), set()
        for row in rows:
            if isinstance(kind := row.get("kind"), str) and kind:
                kinds.add(kind)
            if stage := finding_stage(row):
                stages.add(stage)
        if kinds - self.live_kinds or stages - self.live_stages:
            self.live_kinds.update(kinds)
            self.live_stages.update(stages)
            self._load_choices()

    def clear_live(self) -> None:
        self.live_kinds.clear()
        self.live_stages.clear()
        self._load_choices()

    def _load_choices(self) -> None:
        self._load_combo(self.kind, self.saved_kinds | self.live_kinds, lambda kind: kind.replace("_", " "))
        self._load_combo(self.stage, self.saved_stages | self.live_stages, stage_label)

    @staticmethod
    def _load_combo(combo: QComboBox, values: set[str], label: Callable[[str], str]) -> None:
        active = combo.currentData() or ""
        if active:
            values.add(active)
        if combo.count() == len(values) + 1 and all(combo.itemData(i) in values for i in range(1, combo.count())):
            return
        with QSignalBlocker(combo):
            while combo.count() > 1:
                combo.removeItem(combo.count() - 1)
            for name, value in sorted(((label(value), value) for value in values),
                                      key=lambda pair: (pair[0].casefold(), pair[1])):
                combo.addItem(name, value)
            combo.setCurrentIndex(max(0, combo.findData(active)))

    def _scope(self) -> FindingScope:
        return FindingScope(
            severity=str(self.severity.currentData() or ""),
            kind=str(self.kind.currentData() or ""),
            stage=str(self.stage.currentData() or ""),
            mark=str(self.mark.currentData() or ""),
            search_in=str(self.search_in.currentData() or ""),
        )

    def _live(self) -> None:
        self.on_live(self._scope(), self.host.filter.text())

    def _update_placeholder(self) -> None:
        self.host.filter.setPlaceholderText(tr({
            "path": "Any fragment of the path",
            "details": "Any fragment of the finding details",
        }.get(self.search_in.currentData(), "Search findings by name, path or details")))

    def _apply(self) -> None:
        self._update_placeholder()
        self.host.finding_scope = self._scope()
        self.host.apply()
        self._live()

    def set_text_filter(self, scope: str, text: str) -> None:
        """Apply a live header's text in the shared saved/live filter bar."""
        with QSignalBlocker(self.search_in), QSignalBlocker(self.host.filter):
            self.search_in.setCurrentIndex(max(0, self.search_in.findData(scope)))
            self.host.filter.setText(text)
        self._apply()

    def set_kind_filter(self, value: str) -> None:
        """Share the exact selection with the saved and live lists in this tab."""
        index = self.kind.findData(value)
        if index >= 0:
            self.kind.setCurrentIndex(index)

    def reset(self) -> None:
        for widget in (self.host.filter, self.search_in, self.severity, self.kind, self.stage, self.mark):
            with QSignalBlocker(widget):
                if isinstance(widget, QComboBox):
                    widget.setCurrentIndex(0)
                else:
                    widget.clear()
        self._load_choices()
        self._update_placeholder()
        self.host.finding_scope = FindingScope()
        self.host.clear_column_filters()
        self._live()
