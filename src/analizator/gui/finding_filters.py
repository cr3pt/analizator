"""One visible filter bar controls both lists in a findings tab."""
from collections.abc import Callable, Iterable
from typing import Any

from PySide6.QtCore import QSignalBlocker, QTimer
from PySide6.QtWidgets import QComboBox, QHBoxLayout, QPushButton, QWidget

from analizator.gui.finding_scope import MARKS, FindingScope
from analizator.gui.i18n import tr
from analizator.gui.incident import LEVELS
from analizator.gui.tables import FilterTable


class FindingFilters(QWidget):
    def __init__(self, host: FilterTable, only_alerts: bool,
                 on_live: Callable[[FindingScope, str], None]) -> None:
        super().__init__(host)
        self.host = host
        self.on_live = on_live
        self.live_kinds: set[str] = set()
        self.saved_kinds: set[str] = set()
        self.search_in = self._combo("Search all fields", "Finding text search scope")
        self.search_in.addItem(tr("Search paths"), "path")
        self.search_in.addItem(tr("Search finding details"), "details")
        self.severity = self._combo("Any severity", "Severity")
        self.kind = self._combo("Any artifact type", "Kind")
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
        for combo in (self.search_in, self.severity, self.kind, self.mark):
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
        self._load_kinds()

    def append_live(self, rows: Iterable[dict[str, Any]]) -> None:
        kinds = self._kinds(rows)
        if kinds - self.live_kinds:
            self.live_kinds.update(kinds)
            self._load_kinds()

    def clear_live(self) -> None:
        self.live_kinds.clear()
        self._load_kinds()

    def _load_kinds(self) -> None:
        active = self.kind.currentData() or ""
        values = self.saved_kinds | self.live_kinds | ({active} if active else set())
        if self.kind.count() == len(values) + 1 and all(self.kind.itemData(i) in values
                                                        for i in range(1, self.kind.count())):
            return
        with QSignalBlocker(self.kind):
            while self.kind.count() > 1:
                self.kind.removeItem(self.kind.count() - 1)
            for value in sorted(values, key=str.casefold):
                self.kind.addItem(value.replace("_", " "), value)
            self.kind.setCurrentIndex(max(0, self.kind.findData(active)))

    def _scope(self) -> FindingScope:
        return FindingScope(
            severity=str(self.severity.currentData() or ""),
            kind=str(self.kind.currentData() or ""),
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
        for widget in (self.host.filter, self.search_in, self.severity, self.kind, self.mark):
            with QSignalBlocker(widget):
                if isinstance(widget, QComboBox):
                    widget.setCurrentIndex(0)
                else:
                    widget.clear()
        self._load_kinds()
        self._update_placeholder()
        self.host.finding_scope = FindingScope()
        self.host.clear_column_filters()
        self._live()
