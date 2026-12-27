"""Non-modal live view of bounded samples of file work, never a scan history."""
from collections.abc import Callable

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

from analizator.gui.case_panel import label
from analizator.gui.i18n import tr
from analizator.scan_activity import safe_path

MAX_ROWS = 64
_ENGINES = {"signatures": "File signatures", "hashes": "Hashes and reference database",
            "macho": "Mach-O", "binids": "Binary identifiers", "yara": "YARA", "clamav": "ClamAV"}


class CurrentFiles(QDialog):
    def __init__(self, parent: QWidget, toggle: Callable[[bool], None]) -> None:
        super().__init__(parent)
        self.toggle = toggle
        self._rows: dict[tuple[int, int], tuple[str, str, str]] = {}
        self._dirty = False
        self.setWindowTitle(tr("Files being scanned"))
        self.resize(820, 420)
        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels([tr("Scan"), tr("Engine"), tr("Worker"), tr("File")])
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.table.verticalHeader().hide()
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        self.table.setAlternatingRowColors(True)
        self.hint = label(tr("Starts with the next tracked file. Phases without file tracking stay in the scan checklist."),
                          "muted")
        self.hint.setWordWrap(True)
        self.empty = label(tr("No tracked files right now."), "muted")
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.close)
        layout = QVBoxLayout(self)
        for widget in (self.hint, self.table, self.empty, buttons):
            layout.addWidget(widget)
        self.timer = QTimer(self)
        self.timer.setInterval(200)
        self.timer.timeout.connect(self.refresh)

    def update_file(self, job: int, title: str, message: dict) -> None:
        if not self.isVisible():
            return
        key = job, message["lane"]
        event = message["event"]
        if event["path"]:
            if key not in self._rows and len(self._rows) >= MAX_ROWS:
                return
            self._rows[key] = safe_path(title), tr(_ENGINES[event["engine"]]), safe_path(event["path"])
        else:
            self._rows.pop(key, None)
        self._dirty = True

    def forget(self, job: int) -> None:
        self._rows = {k: v for k, v in self._rows.items() if k[0] != job}
        self._dirty = True

    def refresh(self) -> None:
        if not self._dirty:
            return
        self._dirty = False
        self.table.setRowCount(len(self._rows))
        for row, ((_, pid), (scan, engine, path)) in enumerate(self._rows.items()):
            for col, value in enumerate((scan, engine, str(pid), path)):
                self.table.setItem(row, col, QTableWidgetItem(value))
        self.empty.setVisible(not self._rows)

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
