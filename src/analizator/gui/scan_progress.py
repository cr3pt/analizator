"""Non-modal scan overview. Closing the window never acts on the process."""
import re
import time
from collections import deque
from dataclasses import dataclass, field

from PySide6.QtCore import QEvent, Qt, QTimer, Signal
from PySide6.QtGui import QBrush, QColor, QHideEvent, QIcon, QPalette, QPixmap, QShowEvent
from PySide6.QtWidgets import (
    QAbstractItemView,
    QDialog,
    QDialogButtonBox,
    QHBoxLayout,
    QHeaderView,
    QListWidget,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from analizator.cli_output import printable
from analizator.gui.background import BackgroundJob, describe_progress, elapsed, is_scan
from analizator.gui.case_panel import label
from analizator.gui.current_files import CurrentFiles
from analizator.gui.i18n import tr
from analizator.gui.image_feedback import RamBar
from analizator.gui.scan_health import REPORT_LATE, ScanHealth
from analizator.scan_timing import StageTimes

MAX_SCANS = 20
MAX_STAGES = 80
MAX_LINE = 512
NUMBERS = re.compile(r"\d+(?:[.,]\d+)?")
ETA_TAIL = re.compile(r"\d{1,2}% ETA [~<][^)]{1,24}")


_STATE_LABELS = {
    "pending": ("○", "Waiting"),
    "active": ("▶", "Running"),
    "processed": ("◐", "Scan finished, results pending"),
    "done": ("✓", "Completed"),
    "skipped": ("–", "Skipped"),
    "interrupted": ("!", "Interrupted"),
    "not_run": ("○", "Not run"),
}
# Foregrounds retain at least 4.5:1 on both normal and alternate theme backgrounds.
_STATE_COLORS = {
    "active": ("#166534", "#86efac"),
    "done": ("#1e40af", "#93c5fd"),
    "failed": ("#991b1b", "#fca5a5"),
}
_SCAN_STATES = {"Running": "active", "done": "done", "failed": "failed"}


def _state_color(widget: QWidget, state: str) -> QColor:
    colors = _STATE_COLORS.get(state)
    if colors is None:
        return QColor()
    dark = widget.palette().color(QPalette.ColorRole.Base).lightness() < 128
    return QColor(colors[dark])


_STAGE_LABELS = {
    "open_source": "Open evidence",
    "hashes": "Hashes and reference database",
    "evtx_rules": "EVTX rules",
    "finalize": "Save scan result",
    "signatures": "File signatures",
    "deep_browsers": "Deep search: browser history",
    "deep_formats": "Deep search: file formats",
    "clamav": "ClamAV",
    "yara": "YARA",
    "ransomware": "Ransomware",
    "evtx": "EVTX",
    "iis": "IIS logs",
    "apache": "Apache logs",
    "nginx": "NGINX logs",
    "exchange": "Exchange logs",
    "postgresql": "PostgreSQL logs",
    "redis": "Redis logs",
    "ssh": "SSH server logs",
    "mft": "MFT",
    "usnjrnl": "USN Journal",
    "logfile": "NTFS transaction log",
}


def stage_label(name: str) -> str:
    for suffix, phase_label in (("_unrecognized", "Unrecognized files"), ("_recognized", "Recognized files in background")):
        if name.endswith(suffix):
            return f"{stage_label(name.removesuffix(suffix))} · {tr(phase_label)}"
    return tr(_STAGE_LABELS[name]) if name in _STAGE_LABELS else name.replace("_", " ")

_PHASES = ("Stage I – image analysis", "Stage II – files absent from NSRL",
           "Stage III – files known to NSRL", "Stage IV – DEEP SEARCH", "Finalization")


def _checklist_layout(rows, fused):
    """Keep scan plan order within phases and preserve the original keys for live updates."""
    phased = fused or any(name.endswith(("_unrecognized", "_recognized")) for name, _ in rows)
    deep = any(name in ("deep_formats", "deep_browsers") for name, _ in rows)
    if not phased and not deep:
        return tuple((name, False) for name, _ in rows)
    groups: list[list[str]] = [[] for _ in _PHASES]
    for name, _ in rows:
        if name in ("evtx_rules", "finalize"):
            groups[4].append(name)
        elif name in ("deep_formats", "deep_browsers") or (deep and not phased):
            groups[3].append(name)
        elif name in ("open_source", "hashes", "signatures"):
            groups[0].append(name)
        elif name.endswith("_recognized"):
            groups[2].append(name)
        else:
            # Whole-volume detectors run once during the first detector pass.
            groups[1].append(name)
    layout: list[tuple[str, bool]] = []
    for title, names in zip(_PHASES, groups):
        if names:
            layout.append((title, True))
            layout.extend((name, False) for name in names)
    return tuple(layout)


def stage_duration(ms: int) -> str:
    return tr("<1 s") if ms < 1000 else elapsed(ms // 1000)


def _stage(text: str) -> str:
    """Coalesce changing file counts, percentages and ETAs into one stage."""
    core = text.partition(" | ")[0]
    return NUMBERS.sub("#", ETA_TAIL.sub("", core)).strip()


@dataclass
class Scan:
    title: str
    started: float
    preliminary: bool
    health: ScanHealth
    ended: float | None = None
    status: str = "Running"
    summary: str = ""
    current: str = ""
    stage_key: str = ""
    ram: dict[str, int] | None = None
    checklist: dict[str, str] = field(default_factory=dict)
    process_slots: dict[str, int] = field(default_factory=dict)
    queue_by_lane: dict[int, str] = field(default_factory=dict)
    discovery: dict[str, tuple[int, int, bool]] = field(default_factory=dict)
    stages: deque[tuple[int, str]] = field(default_factory=lambda: deque(maxlen=MAX_STAGES))
    timing: StageTimes = field(default_factory=StageTimes)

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


    def observe_checklist(self, event: dict) -> None:
        if self.ended is not None:
            return
        if "ram_used" in event:
            self.ram = event
        elif "lane" in event:
            if event["waiting"] and (name := event.get("name")) in self.checklist:
                self.queue_by_lane[event["lane"]] = name
            else:
                self.queue_by_lane.pop(event["lane"], None)
        elif "rows" in event:
            self.queue_by_lane.clear()
            self.discovery.clear()
            self.checklist = dict(event["rows"])
            self.timing.plan(self.checklist)
            self.process_slots.clear()
        elif (name := event.get("name")) in self.checklist:
            if "walked" in event:
                self.discovery[name] = event["walked"], event["candidates"], event["enumerating"]
                return
            self.checklist[name] = event["state"]
            self.timing.mark(name, event["state"])
            if event["state"] != "active":
                self.process_slots.pop(name, None)
                self.discovery.pop(name, None)
            elif "process_slots" in event:
                self.process_slots[name] = event["process_slots"]

    def checklist_rows(self) -> tuple[tuple[str, str], ...]:
        if self.ended is None:
            return tuple(self.checklist.items())
        return tuple((name, "interrupted" if state in ("active", "processed") else
                      "not_run" if state == "pending" else state) for name, state in self.checklist.items())


class ScanProgressWindow(QDialog):
    pin_requested = Signal()
    close_pinned_requested = Signal()

    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("Scan progress"))
        self.resize(820, 620)
        self._history: deque[Scan] = deque(maxlen=MAX_SCANS)
        self._running: dict[int, Scan] = {}
        self._file_jobs: dict[int, BackgroundJob] = {}
        self._select_new_on_show = False
        self._rendered: tuple[Scan, tuple[tuple[int, str], ...]] | None = None
        self._checklist_rendered: tuple[tuple, bool, bool] | None = None
        self._checklist_layout: tuple[tuple[str, bool], ...] = ()
        self._status_icons: dict[str, QIcon] = {}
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
        self.health_status = label("", "heading")
        self.health_status.hide()
        self.ram_bar = RamBar()
        self.bar = QProgressBar()
        self.bar.hide()
        self.checklist_title = label("", "heading")
        self.checklist_title.hide()
        self.checklist = QListWidget()
        self.checklist.setAccessibleName(tr("Scan checklist"))
        self.checklist.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        self.checklist.setAlternatingRowColors(True)
        self.checklist.hide()
        self.steps = QPlainTextEdit()
        self.steps.setReadOnly(True)
        self.steps.setAccessibleName(tr("Scan stages"))
        self.steps.setPlaceholderText(tr("Scan stages will appear here."))
        self.current_files = CurrentFiles(self, self._toggle_files)
        self.current_files_btn = QPushButton(tr("Files being scanned"))
        self.current_files_btn.clicked.connect(self.current_files.show)
        buttons = self.buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.addButton(self.current_files_btn, QDialogButtonBox.ButtonRole.ActionRole)
        self.pin_btn = QPushButton(tr("Pin below evidence"))
        self.pin_btn.hide()
        self.pin_btn.clicked.connect(self.pin_requested.emit)
        buttons.addButton(self.pin_btn, QDialogButtonBox.ButtonRole.ActionRole)
        buttons.rejected.connect(self.reject)
        layout = QVBoxLayout(self)
        self.pinned_header = QWidget(self)
        header = QHBoxLayout(self.pinned_header)
        header.setContentsMargins(0, 0, 0, 0)
        header.addWidget(label(tr("Scan progress"), "heading"), 1)
        self.close_pinned_btn = QToolButton(self.pinned_header)
        self.close_pinned_btn.setText("×")
        self.close_pinned_btn.setAccessibleName(tr("Close scan progress"))
        self.close_pinned_btn.setToolTip(tr("Close scan progress"))
        self.close_pinned_btn.clicked.connect(self.reject)
        header.addWidget(self.close_pinned_btn)
        self.pinned_header.hide()
        layout.addWidget(self.pinned_header)
        self.active_title = label(tr("Active scans"), "heading")
        self.active_title.hide()
        layout.addWidget(self.active_title)
        self.active_summary = label("", "muted")
        self.active_summary.hide()
        layout.addWidget(self.active_summary)
        layout.addWidget(label(tr("Closing this window does not stop the scan. History is kept for this session."), "muted"))
        layout.addWidget(self.table, 1)
        for widget in (self.summary, self.bar, self.ram_bar, self.metrics, self.health_status):
            layout.addWidget(widget)
        layout.addWidget(self.checklist_title)
        layout.addWidget(self.checklist, 3)
        layout.addWidget(self.steps, 1)
        layout.addWidget(buttons)
        self._timer = QTimer(self)
        self._timer.setInterval(500)
        self._timer.timeout.connect(self._refresh)

    def set_pinned(self, pinned: bool) -> None:
        self.pinned_header.setVisible(pinned)
        self.active_title.setVisible(pinned)
        self.active_summary.setVisible(pinned)
        if pinned:
            self._refresh_active_summary()
        self.buttons.setOrientation(Qt.Orientation.Vertical if pinned else Qt.Orientation.Horizontal)
        self.pin_btn.setText(tr("Unpin to a separate window" if pinned else "Pin below evidence"))

    def reject(self) -> None:
        if self.isWindow():
            super().reject()
        else:
            self.close_pinned_requested.emit()

    def _toggle_files(self, enabled: bool) -> None:
        for job in self._file_jobs.values():
            job.show_current_files(enabled)

    def _update_file(self, message: dict) -> None:
        job = self.sender()
        if job is not None and (scan := self._running.get(id(job))) is not None:
            self.current_files.update_file(id(job), tr(scan.title), message)

    def track(self, job: BackgroundJob) -> None:
        if not is_scan(job.job):
            return
        scan = Scan(job.job.title[:MAX_LINE], job.started, "--hashdb" in job.job.args and "--hashdb-last" not in job.job.args, job.health)
        self._history.appendleft(scan)
        self._running[id(job)] = scan
        job.progress.connect(scan.observe)
        job.checklist.connect(scan.observe_checklist)
        if job.job.args[:1] == ("scan",):
            self._file_jobs[id(job)] = job
            job.current_file.connect(self._update_file)
            if self.current_files.isVisible():
                job.show_current_files(True)
        if self.isVisible():
            self._sync(select_new=True)
        else:
            # Opening the hidden window should follow the job started since
            # it was closed, not the previously selected (often same-title) scan.
            self._select_new_on_show = True

    def select_running(self, job: BackgroundJob | None) -> None:
        if job is not None and job.running and (scan := self._running.get(id(job))) is not None:
            row = next((i for i, item in enumerate(self._history) if item is scan), None)
            if row is not None:
                self.table.selectRow(row)
                self.table.scrollToItem(self.table.item(row, 0))

    def end(self, job: BackgroundJob, status: str, summary: str = "") -> None:
        scan = self._running.pop(id(job), None)
        if scan is None:
            return
        scan.ended, scan.status, scan.summary = time.monotonic(), status, summary[:MAX_LINE]
        job.progress.disconnect(scan.observe)
        job.checklist.disconnect(scan.observe_checklist)
        if self._file_jobs.pop(id(job), None) is not None:
            job.current_file.disconnect(self._update_file)
            self.current_files.forget(id(job))
            self.current_files.refresh()
        if self.isVisible():
            self._refresh()

    def _active_summaries(self) -> tuple[str, ...]:
        """Read only tracked active jobs; no polling of evidence or job history."""
        result = []
        for scan in reversed(self._running.values()):
            text, pct, _, _ = describe_progress(scan.current, scan.preliminary)
            state = f"{pct}%" if pct is not None and scan.health.age < REPORT_LATE else tr("Running")
            detail = text or tr("Waiting for scan progress…")
            title = tr(scan.title or "Scan")
            result.append(f"{printable(title)}\n{state} · {elapsed(scan.seconds())} · {printable(detail)}")
        return tuple(result)

    def _refresh_active_summary(self) -> None:
        if self.active_summary.isHidden():
            return
        text = "\n\n".join(self._active_summaries()) or tr("No active scans.")
        if text != self.active_summary.text():
            self.active_summary.setText(text)

    def open_window(self) -> None:
        self.show()
        self.raise_()
        self.activateWindow()

    def showEvent(self, event: QShowEvent) -> None:
        super().showEvent(event)
        self._sync(select_new=self._select_new_on_show)
        self._select_new_on_show = False
        self._timer.start()

    def hideEvent(self, event: QHideEvent) -> None:
        self._timer.stop()
        self.current_files.close()
        super().hideEvent(event)

    def changeEvent(self, event: QEvent) -> None:
        super().changeEvent(event)
        if event.type() == QEvent.Type.PaletteChange and hasattr(self, "_timer"):
            self._status_icons.clear()
            self._checklist_rendered = None
            if self.isVisible() and self.table.rowCount() == len(self._history):
                self._refresh()

    def _show_scan_status(self, item: QTableWidgetItem, status: str) -> None:
        item.setText(tr(status))
        # Keep Qt's normal selected/unselected text colors in the selectable history table.
        state = _SCAN_STATES.get(status, "")
        if state not in self._status_icons:
            color = _state_color(self, state)
            pixmap = QPixmap(8, 8)
            pixmap.fill(color if color.isValid() else Qt.GlobalColor.transparent)
            self._status_icons[state] = QIcon(pixmap)
        item.setIcon(self._status_icons[state])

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
                status = QTableWidgetItem()
                self._show_scan_status(status, scan.status)
                self.table.setItem(row, 1, status)
                self.table.setItem(row, 2, QTableWidgetItem(elapsed(scan.seconds())))
                if id(scan) == selected:
                    preferred = row
            if self._history:
                self.table.selectRow(preferred)
        finally:
            self.table.blockSignals(False)
        self._refresh_active_summary()
        self._details()

    def _refresh(self) -> None:
        self._refresh_active_summary()
        for row, scan in enumerate(self._history):
            self._show_scan_status(self.table.item(row, 1), scan.status)
            self.table.item(row, 2).setText(elapsed(scan.seconds()))
        self._details()

    def _details(self) -> None:
        row = self.table.currentRow()
        if not 0 <= row < len(self._history):
            return
        scan = self._history[row]
        text, pct, left, metrics = describe_progress(scan.current, scan.preliminary)
        active = scan.ended is None
        health = scan.health
        # Avoid displaying a stale ETA/speed as news while a scanner is quiet.
        if health.age >= REPORT_LATE:
            pct, left, metrics = None, None, ""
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
        self.ram_bar.display(scan.ram if active else None)
        self.bar.setVisible(active)
        self.metrics.setText(metrics if active else "")
        self.health_status.setVisible(active)
        if active:
            parts = [tr("Last scan progress: {time} ago").format(time=elapsed(health.age))]
            if health.children is not None:
                parts.append(tr("Child processes: {n}").format(n=health.children))
            if health.waiting:
                parts.append(tr("Groups waiting for space in the results queue: {n}").format(n=len(health.waiting)))
            reason = {
                "busy": "Processes use CPU, but no new scan progress was reported.",
                "idle": "Possible stall or I/O wait. The scan was not stopped.",
                "unknown": "No new scan progress. Process activity could not be measured.",
            }.get(health.state())
            if reason:
                parts.append(tr(reason))
            self.health_status.setText(" · ".join(parts))
        else:
            self.health_status.clear()
        _, measured = scan.timing.snapshot(end=None if scan.ended is None else int(scan.ended * 1_000_000_000))
        durations = {name: stage_duration(ms) for name, _, ms in measured if ms is not None}
        self._show_checklist(scan.checklist_rows(), scan.process_slots, set(scan.queue_by_lane.values()), scan.discovery,
                             durations=durations, failed=scan.status == "failed", fused=scan.preliminary)
        snapshot = tuple(scan.stages)
        changed_scan = self._rendered is None or self._rendered[0] is not scan
        if changed_scan or (self._rendered is not None and self._rendered[1] != snapshot):
            scroll = self.steps.verticalScrollBar()
            position, follow = scroll.value(), changed_scan or scroll.value() == scroll.maximum()
            self.steps.setPlainText("\n".join(f"{elapsed(secs)}  {line}" for secs, line in snapshot))
            scroll.setValue(scroll.maximum() if follow else position)
            self._rendered = scan, snapshot

    def _show_checklist(self, rows: tuple[tuple[str, str], ...], slots: dict[str, int], waiting: set[str],
                        discovery: dict[str, tuple[int, int, bool]], *,
                        durations: dict[str, str] | None = None, failed: bool, fused: bool = False) -> None:
        self.checklist.setVisible(bool(rows))
        self.checklist_title.setVisible(bool(rows))
        shown = tuple((name, state, slots.get(name) if state == "active" else None,
                       state in ("active", "processed") and name in waiting,
                       discovery.get(name) if state == "active" else None,
                       (durations or {}).get(name)) for name, state in rows)
        snapshot = shown, failed, fused
        if self._checklist_rendered == snapshot:
            return
        self._checklist_rendered = snapshot
        self.checklist_title.setText(tr("Completed tasks: {} / {}").format(
            sum(state == "done" for _, state in rows), len(rows)))
        scroll = self.checklist.verticalScrollBar()
        position = scroll.value()
        layout = _checklist_layout(rows, fused)
        if layout != self._checklist_layout:
            self.checklist.clear()
            self._checklist_layout = layout
            for name, header in layout:
                self.checklist.addItem(tr(name) if header else "")
                if header:
                    item = self.checklist.item(self.checklist.count() - 1)
                    font = item.font()
                    font.setBold(True)
                    item.setFont(font)
                    item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsSelectable)
        status_by_name = {name: (state, count, queued, found, duration)
                          for name, state, count, queued, found, duration in shown}
        for i, (name, header) in enumerate(layout):
            if header:
                continue
            state, count, queued, found, duration = status_by_name[name]
            mark, status = _STATE_LABELS[state]
            item = self.checklist.item(i)
            label = stage_label(name.removesuffix("_unrecognized").removesuffix("_recognized"))
            text = f"{mark}  {label} · {tr(status)}"
            if duration is not None:
                text += f" · {duration}"
            if count == 1:
                text += f" · {tr('1 process')}"
            elif count is not None:
                text += f" · {tr('pool: up to {} processes').format(count)}"
            if found is not None:
                walked, candidates, enumerating = found
                if enumerating:
                    text += f" · {tr('Looking for input files')}"
                text += f" · {tr('Entries visited: {} · candidates: {}').format(walked, candidates)}"
            if queued:
                text += f" · {tr('waiting for space in the results queue')}"
            item.setText(text)
            item.setToolTip(text)
            color = _state_color(self, "failed" if failed and state == "interrupted" else state)
            item.setForeground(QBrush(color) if color.isValid() else QBrush())
        scroll.setValue(position)
