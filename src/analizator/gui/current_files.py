"""Non-modal live view of bounded samples of file work, never a scan history."""
from collections.abc import Callable
from dataclasses import dataclass
from html import escape
from time import monotonic

from PySide6.QtCore import QTimer
from PySide6.QtGui import QHideEvent, QShowEvent
from PySide6.QtWidgets import (
    QAbstractItemView,
    QDialog,
    QDialogButtonBox,
    QHeaderView,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from analizator.gui.background import elapsed
from analizator.gui.case_panel import label
from analizator.gui.i18n import tr
from analizator.scan_activity import safe_path

MAX_ROWS = 64
_ENGINES = {"signatures": "File signatures", "hashes": "Hashes and reference database",
            "macho": "Mach-O", "binids": "Binary identifiers", "yara": "YARA", "clamav": "ClamAV"}


@dataclass(frozen=True)
class Sample:
    scan: str
    engine: str
    engine_label: str
    path: str
    changed: float
    active: bool = True


class CurrentFiles(QDialog):
    def __init__(self, parent: QWidget, toggle: Callable[[bool], None]) -> None:
        super().__init__(parent)
        self.toggle = toggle
        self._rows: dict[tuple[int, int], Sample] = {}
        self._dirty = False
        self.setWindowTitle(tr("Files being scanned"))
        self.resize(1020, 420)
        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels([
            tr("Scan"), tr("Engine"), tr("Worker"), tr("File"), tr("Status"), tr("Since change"),
        ])
        for col in (0, 1, 2, 4, 5):
            self.table.horizontalHeader().setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.table.verticalHeader().hide()
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        self.table.setAlternatingRowColors(True)
        self.hint = label(tr(
            "Shows one sample per worker. The last file stays visible until another sample arrives. "
            "Phases without file tracking stay in the scan checklist."), "muted")
        self.hint.setWordWrap(True)
        self.empty = label(tr("No tracked files right now."), "muted")
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.close)
        layout = QVBoxLayout(self)
        for widget in (self.hint, self.table, self.empty, buttons):
            layout.addWidget(widget)
        self.timer = QTimer(self)
        self.timer.setInterval(1000)
        self.timer.timeout.connect(self.refresh)

    def update_file(self, job: int, title: str, message: dict) -> None:
        if not self.isVisible():
            return
        key = job, message["lane"]
        event = message["event"]
        previous = self._rows.get(key)
        engine = event["engine"]
        if event["path"]:
            if previous is None and len(self._rows) >= MAX_ROWS:
                inactive = next((k for k, row in self._rows.items() if not row.active), None)
                if inactive is None:
                    return
                del self._rows[inactive]
            self._rows[key] = Sample(safe_path(title), engine, tr(_ENGINES[engine]),
                                     safe_path(event["path"]), monotonic())
        elif previous is not None and previous.active and previous.engine == engine:
            self._rows[key] = Sample(previous.scan, engine, previous.engine_label,
                                     previous.path, monotonic(), active=False)
        else:
            return
        self._dirty = True

    def forget(self, job: int) -> None:
        self._rows = {k: v for k, v in self._rows.items() if k[0] != job}
        self._dirty = True

    def refresh(self) -> None:
        if self._dirty:
            self._dirty = False
            self.table.setRowCount(len(self._rows))
            for row, ((_, pid), sample) in enumerate(self._rows.items()):
                state = tr("Scanning sample") if sample.active else tr("Last checked file")
                for col, value in enumerate((sample.scan, sample.engine_label, str(pid), sample.path, state, "")):
                    item = self.table.item(row, col)
                    if item is None:
                        item = QTableWidgetItem()
                        self.table.setItem(row, col, item)
                    item.setText(value)
                    if col == 3:
                        item.setToolTip(f"<qt>{escape(value)}</qt>")
            self.empty.setVisible(not self._rows)
        now = monotonic()
        for row, sample in enumerate(self._rows.values()):
            self.table.item(row, 5).setText(elapsed(max(0, int(now - sample.changed))))

    def showEvent(self, event: QShowEvent) -> None:
        super().showEvent(event)
        self.toggle(True)
        self.timer.start()

    def hideEvent(self, event: QHideEvent) -> None:
        self.toggle(False)
        self.timer.stop()
        self._rows.clear()
        self._dirty = True
        self.refresh()
        super().hideEvent(event)
