"""Case-wide triage with drill-down by detector level, module and ATT&CK technique."""
from collections import Counter

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QButtonGroup, QComboBox, QHBoxLayout, QLabel, QPushButton

from analizator.gui.attack_help import tooltip
from analizator.gui.i18n import tr
from analizator.gui.incident import LEVELS, Row, level, overview
from analizator.gui.incident_cards import IncidentCards
from analizator.gui.tables import FilterTable

COLUMNS = [("severity", "Severity"), ("time", "Time"), ("kind", "Kind"), ("path", "Path"),
           ("module", "Module"), ("attack", "ATT&CK"), ("tags", "Tags"), ("id", "ID"), ("detail", "Detail")]


class Dashboard(FilterTable):
    locate = Signal(object)

    def __init__(self) -> None:
        super().__init__(COLUMNS)
        self.summary = QLabel()
        self.summary.setTextFormat(Qt.TextFormat.PlainText)
        self.summary.setWordWrap(True)
        self.box.insertWidget(0, self.summary)
        self.group = QButtonGroup(self)
        self.buttons: dict[str, QPushButton] = {}
        controls = QHBoxLayout()
        for key in ("all", *LEVELS):
            button = QPushButton()
            button.setCheckable(True)
            self.group.addButton(button)
            self.buttons[key] = button
            controls.addWidget(button)
            button.clicked.connect(self.apply)
        self.buttons["all"].setChecked(True)
        self.box.insertLayout(1, controls)
        self.module, self.technique = QComboBox(), QComboBox()
        selectors = QHBoxLayout()
        for combo in (self.module, self.technique):
            combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
            combo.activated.connect(self.apply)
            selectors.addWidget(combo, 1)
        self.technique.currentIndexChanged.connect(self._technique_tip)
        self.jump = QPushButton(tr("Show on timeline"))
        self.jump.setEnabled(False)
        self.jump.clicked.connect(self._jump)
        self.view.selectionModel().selectionChanged.connect(self._selection)
        selectors.addWidget(self.jump)
        self.box.insertLayout(2, selectors)
        self.reconstruction = IncidentCards(self)
        self.box.insertWidget(3, self.reconstruction)
        self.refresh([])

    def _technique_tip(self, index: int) -> None:
        self.technique.setToolTip(tooltip(str(self.technique.itemData(index) or "")))

    def _selection(self) -> None:
        row = self.selected()
        self.jump.setEnabled(row is not None and row["ts_ns"] is not None)

    def _jump(self) -> None:
        row = self.selected()
        if row is not None and row["ts_ns"] is not None:
            self.locate.emit(row["id"])

    def apply(self) -> None:
        mod, tech = self.module.currentData(), self.technique.currentData()
        key = next((k for k, btn in self.buttons.items() if btn.isChecked()), "all")

        def keep(row: Row) -> bool:
            return ((key == "all" or level(row) == key)
                    and (mod is None or row["module"] == mod)
                    and (tech is None or tech in (t.strip() for t in row["attack"].split(","))))

        self.predicate = None if key == "all" and mod is None and tech is None else keep
        super().apply()
        self.jump.setEnabled(False)

    @staticmethod
    def _options(combo: QComboBox, title: str, counts: Counter[str]) -> None:
        previous = combo.currentData()
        combo.clear()
        combo.addItem(tr(title), None)
        for key, n in counts.most_common():
            combo.addItem(f"{key} ({n})", key)
            if title == "All ATT&CK techniques":
                combo.setItemData(combo.count() - 1, tooltip(key), Qt.ItemDataRole.ToolTipRole)
        if previous is not None:
            combo.setCurrentIndex(max(0, combo.findData(previous)))

    def refresh(self, rows: list[Row]) -> None:
        stats = overview(rows)
        self.summary.setText(tr("All case artifacts · {} modules · {} techniques · {} undated").format(
            len(stats.modules), len(stats.techniques), stats.undated)
            + (f"\n{stats.first} — {stats.last}" if stats.first else ""))
        for key, button in self.buttons.items():
            n = len(rows) if key == "all" else stats.levels[key]
            button.setText(f"{tr(key.title())}  {n}")
        self._options(self.module, "All modules", stats.modules)
        self._options(self.technique, "All ATT&CK techniques", stats.techniques)
        self.jump.setEnabled(False)
        self.set_rows(stats.findings)
