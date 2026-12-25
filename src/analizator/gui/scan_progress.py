"""Non-modal scan overview. Closing the window never acts on the process."""
import re
import time
from collections import deque
from dataclasses import dataclass, field

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QHideEvent, QShowEvent
from PySide6.QtWidgets import (
    QAbstractItemView,
    QDialog,
    QDialogButtonBox,
    QHeaderView,
    QPlainTextEdit,
    QProgressBar,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from analizator.gui.background import BackgroundJob, describe_progress, elapsed, is_scan
from analizator.gui.case_panel import label
from analizator.gui.i18n import tr

MAX_SCANS = 20
MAX_STAGES = 80
MAX_LINE = 512
NUMBERS = re.compile(r"\d+(?:[.,]\d+)?")
ETA_TAIL = re.compile(r"\d{1,2}% ETA [~<][^)]{1,24}")


def _stage(text: str) -> str:
    """Coalesce changing file counts, percentages and ETAs into one stage."""
    core = text.partition(" | ")[0]
    return NUMBERS.sub("#", ETA_TAIL.sub("", core)).strip()


@dataclass
class Scan:
    title: str
    started: float
    preliminary: bool
    ended: float | None = None
    status: str = "Running"
    summary: str = ""
    current: str = ""
    stage_key: str = ""
    stages: deque[tuple[int, str]] = field(default_factory=lambda: deque(maxlen=MAX_STAGES))

    def seconds(self) -> int:
        return max(0, int((time.monotonic() if self.ended is None else self.ended) - self.started))

    def observe(self, text: str) -> None:
        if self.ended is not None:
            return
        self.current = text[:MAX_LINE]
        key = _stage(self.current)
        if not key:
            return
        readable, _, _, _ = describe_progress(self.current, self.preliminary)
        if self.stage_key == key:
            started, _ = self.stages[-1]
            self.stages[-1] = started, readable
        else:
            self.stage_key = key
            self.stages.append((self.seconds(), readable))


class ScanProgressWindow(QDialog):
    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("Scan progress"))
        self.resize(760, 480)
        self._history: deque[Scan] = deque(maxlen=MAX_SCANS)
        self._running: dict[int, Scan] = {}
        self._rendered: tuple[Scan, tuple[tuple[int, str], ...]] | None = None
        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels([tr("Scan"), tr("Status"), tr("Elapsed")])
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for column in (1, 2):
            self.table.horizontalHeader().setSectionResizeMode(column, QHeaderView.ResizeMode.ResizeToContents)
        self.table.verticalHeader().hide()
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.itemSelectionChanged.connect(self._details)
        self.summary = label(tr("No scans in this session."), "heading")
        self.metrics = label("", "muted")
        self.bar = QProgressBar()
        self.bar.hide()
        self.steps = QPlainTextEdit()
        self.steps.setReadOnly(True)
        self.steps.setAccessibleName(tr("Scan stages"))
        self.steps.setPlaceholderText(tr("Scan stages will appear here."))
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.close)
        layout = QVBoxLayout(self)
        layout.addWidget(label(tr("Closing this window does not stop the scan. History is kept for this session."), "muted"))
        layout.addWidget(self.table, 1)
        for widget in (self.summary, self.bar, self.metrics):
            layout.addWidget(widget)
        layout.addWidget(self.steps, 2)
        layout.addWidget(buttons)
        self._timer = QTimer(self)
        self._timer.setInterval(500)
        self._timer.timeout.connect(self._refresh)

    def track(self, job: BackgroundJob) -> None:
        if not is_scan(job.job):
            return
        scan = Scan(job.job.title[:MAX_LINE], job.started, "--preliminary" in job.job.args)
        self._history.appendleft(scan)
        self._running[id(job)] = scan
        job.progress.connect(scan.observe)
        if self.isVisible():
            self._sync(select_new=True)

    def end(self, job: BackgroundJob, status: str, summary: str = "") -> None:
        scan = self._running.pop(id(job), None)
        if scan is None:
            return
        scan.ended, scan.status, scan.summary = time.monotonic(), status, summary[:MAX_LINE]
        job.progress.disconnect(scan.observe)
        if self.isVisible():
            self._refresh()

    def open_window(self) -> None:
        self.show()
        self.raise_()
        self.activateWindow()

    def showEvent(self, event: QShowEvent) -> None:
        super().showEvent(event)
        self._sync()
        self._timer.start()

    def hideEvent(self, event: QHideEvent) -> None:
        self._timer.stop()
        super().hideEvent(event)

    def _sync(self, *, select_new: bool = False) -> None:
        item = self.table.item(self.table.currentRow(), 0)
        selected = item.data(Qt.ItemDataRole.UserRole) if item is not None and not select_new else None
        self.table.blockSignals(True)
        try:
            self.table.setRowCount(len(self._history))
            preferred = 0
            for row, scan in enumerate(self._history):
                title = QTableWidgetItem(tr(scan.title))
                title.setData(Qt.ItemDataRole.UserRole, id(scan))
                self.table.setItem(row, 0, title)
                self.table.setItem(row, 1, QTableWidgetItem(tr(scan.status)))
                self.table.setItem(row, 2, QTableWidgetItem(elapsed(scan.seconds())))
                if id(scan) == selected:
                    preferred = row
            if self._history:
                self.table.selectRow(preferred)
        finally:
            self.table.blockSignals(False)
        self._details()

    def _refresh(self) -> None:
        for row, scan in enumerate(self._history):
            self.table.item(row, 1).setText(tr(scan.status))
            self.table.item(row, 2).setText(elapsed(scan.seconds()))
        self._details()

    def _details(self) -> None:
        row = self.table.currentRow()
        if not 0 <= row < len(self._history):
            return
        scan = self._history[row]
        text, pct, left, metrics = describe_progress(scan.current, scan.preliminary)
        active = scan.ended is None
        if active:
            self.bar.setRange(0, 0 if pct is None else 100)
            if pct is not None:
                self.bar.setValue(pct)
            headline = text or tr("Waiting for scan progress…")
            if left:
                headline += f" · {tr('left')} {left}"
        else:
            headline = scan.summary or tr(scan.status)
        self.summary.setText(headline)
        self.bar.setVisible(active)
        self.metrics.setText(metrics if active else "")
        snapshot = tuple(scan.stages)
        changed_scan = self._rendered is None or self._rendered[0] is not scan
        if changed_scan or (self._rendered is not None and self._rendered[1] != snapshot):
            scroll = self.steps.verticalScrollBar()
            position, follow = scroll.value(), changed_scan or scroll.value() == scroll.maximum()
            self.steps.setPlainText("\n".join(f"{elapsed(secs)}  {line}" for secs, line in snapshot))
            scroll.setValue(scroll.maximum() if follow else position)
            self._rendered = scan, snapshot
