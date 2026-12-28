# FILE: src/analizator/gui/case_panel.py
"""Case side panel and the start page shown before anything is open (T-040g).

Labels are PLAIN text; evidence names only ever reach setText of a PlainText label or a list item.
"""
from collections.abc import Callable
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from analizator.case_evidence_status import path_availability
from analizator.commands_fs import printable
from analizator.gui.casedata import Evidence
from analizator.gui.filter_popup import evidence_tooltip
from analizator.gui.i18n import tr
from analizator.gui.tables import FilterTable


def label(text: str = "", role: str = "", wrap: bool = True) -> QLabel:
    lbl = QLabel(text)
    lbl.setTextFormat(Qt.TextFormat.PlainText)
    lbl.setWordWrap(wrap)
    if role:
        lbl.setProperty("role", role)
    return lbl


def _line() -> QFrame:
    line = QFrame()
    line.setFrameShape(QFrame.Shape.HLine)
    line.setFrameShadow(QFrame.Shadow.Sunken)
    return line


class CasePanel(QWidget):
    """Case name and examiner, evidence list (with an empty-state hint), partition and APFS volume."""

    def __init__(self) -> None:
        super().__init__()
        self.setObjectName("panel")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.setMinimumWidth(280)
        self.case_name = label(tr("No case open"), "heading")
        self.examiner = label("", "muted")
        self.saved_scope = label("", "muted")
        self.open_saved = QPushButton(tr("Open saved media"))
        self.saved_scope.hide()
        self.open_saved.hide()
        self.locations = QPushButton(tr("Evidence locations…"))
        self.evidence = QListWidget()
        self.evidence.setAlternatingRowColors(True)
        self.evidence_empty = label(tr("No evidence yet. Use Case > Add image... "
                                       "or Open evidence... to add a disk image."), "muted")
        self.evidence_empty.setAlignment(Qt.AlignmentFlag.AlignTop)
        self.evidence_stack = QStackedWidget()
        self.evidence_stack.addWidget(self.evidence)
        self.evidence_stack.addWidget(self.evidence_empty)
        self.parts = QComboBox()
        self.parts.setMinimumContentsLength(12)
        self.parts.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.volume = QSpinBox()
        self.volume.setRange(0, 99)
        self.volume.setToolTip(tr("APFS volume index inside the container"))
        self.snapshot = QComboBox()
        self.snapshot.setMinimumContentsLength(12)
        self.snapshot.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.snapshot.setToolTip(tr("Read the volume as it was in this APFS snapshot or Volume Shadow Copy"))
        self.show_snapshots([])
        form = QFormLayout()
        form.setVerticalSpacing(6)
        form.setRowWrapPolicy(QFormLayout.RowWrapPolicy.WrapAllRows)
        form.addRow(label(tr("Partition"), wrap=False), self.parts)
        form.addRow(label(tr("APFS volume"), wrap=False), self.volume)
        form.addRow(label(tr("Snapshot / shadow copy"), wrap=False), self.snapshot)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(12, 8, 12, 12)
        lay.setSpacing(8)
        lay.addWidget(self.case_name)
        lay.addWidget(self.examiner)
        lay.addWidget(_line())
        lay.addWidget(label(tr("Evidence"), "heading"))
        lay.addWidget(self.evidence_stack, 1)
        lay.addWidget(self.saved_scope)
        lay.addWidget(self.open_saved)
        lay.addWidget(self.locations)
        active_title = tr("Active scans")
        self.active_scans = QListWidget()
        self.active_scans.setAccessibleName(active_title)
        self.active_scans.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        self.active_scans.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.active_scans.setAlternatingRowColors(True)
        self.active_scans.hide()
        self.active_scans_empty = label(tr("No active scans."), "muted")
        self._active_rows: tuple[str, ...] = ()
        lay.addWidget(label(active_title, "heading"))
        lay.addWidget(self.active_scans_empty)
        lay.addWidget(self.active_scans)
        self.scan_progress_area = QScrollArea()
        self.scan_progress_area.setWidgetResizable(True)
        self.scan_progress_area.setAccessibleName(tr("Pinned scan progress"))
        self.scan_progress_area.setMinimumHeight(155)
        self.scan_progress_area.hide()
        lay.addWidget(self.scan_progress_area, 2)
        lay.addWidget(_line())
        lay.addWidget(label(tr("File system"), "heading"))
        lay.addLayout(form)
        self.show_case(None, "")

    def show_active_scans(self, summaries: tuple[str, ...]) -> None:
        if summaries == self._active_rows:
            return
        self._active_rows = summaries
        view = self.active_scans
        while view.count() > len(summaries):
            view.takeItem(view.count() - 1)
        for i, summary in enumerate(summaries):
            item = view.item(i)
            if item is None:
                item = QListWidgetItem()
                view.addItem(item)
            if item.text() != summary:
                item.setText(summary)
                item.setToolTip(evidence_tooltip(summary))
        if summaries:
            view.setFixedHeight(sum(view.sizeHintForRow(i) for i in range(min(len(summaries), 3)))
                                + 2 * view.frameWidth() + 2)
        view.setVisible(bool(summaries))
        self.active_scans_empty.setVisible(not summaries)

    def show_snapshots(self, snaps: list[tuple[str, Any]]) -> None:
        """snaps: (label, APFS snapshot name or ("vss", N)); the first entry is always the live volume."""
        self.snapshot.blockSignals(True)
        self.snapshot.clear()
        self.snapshot.addItem(tr("Live volume (no snapshot)"), None)
        for text, name in snaps:
            self.snapshot.addItem(printable(text), name)
        self.snapshot.setEnabled(bool(snaps))
        self.snapshot.blockSignals(False)

    def show_case(self, name: str | None, examiner: str) -> None:
        self.case_name.setText(printable(name) if name else tr("No case open"))
        self.examiner.setText(f"{tr('Examiner')}: {printable(examiner)}" if examiner else "")
        self.locations.setEnabled(name is not None)
        self.update_empty()

    def update_empty(self) -> None:
        self.evidence_stack.setCurrentIndex(1 if self.evidence.count() == 0 else 0)


class StartPage(QWidget):
    """What to do first, instead of empty tables."""

    def __init__(self, actions: list[tuple[str, str, Callable[[], object]]]) -> None:
        super().__init__()
        box = QWidget()
        box.setMaximumWidth(620)
        inner = QVBoxLayout(box)
        inner.setSpacing(14)
        inner.addWidget(label(tr("No case open"), "empty-title"))
        inner.addWidget(label(tr("START_HINT"), "muted"))
        hints = {
            "Open evidence...": "Add an image, select a partition and start an analysis.",
            "Open case...": "Resume a saved case and view its existing results.",
            "Browse image (no case)...": "Inspect files without creating a case or storing results.",
        }
        self.buttons: list[QPushButton] = []
        for i, (text, tip, slot) in enumerate(actions):
            item = QFrame()
            item.setProperty("role", "start-option")
            row = QVBoxLayout(item)
            row.setContentsMargins(14, 10, 14, 10)
            row.setSpacing(4)
            btn = QPushButton(tr(text))
            btn.setToolTip(tr(tip))
            if i == 0:
                btn.setProperty("role", "primary")
                btn.setDefault(True)
            btn.clicked.connect(lambda _=False, f=slot: f())
            row.addWidget(btn, alignment=Qt.AlignmentFlag.AlignLeft)
            row.addWidget(label(tr(hints.get(text, tip)), "muted"))
            inner.addWidget(item)
            self.buttons.append(btn)
        inner.addWidget(label(tr("READ_ONLY_NOTE"), "muted"))
        outer = QVBoxLayout(self)
        outer.addStretch(1)
        row = QHBoxLayout()
        row.addStretch(1)
        row.addWidget(box, 3)
        row.addStretch(1)
        outer.addLayout(row)
        outer.addStretch(2)


def location_status(status: str) -> str:
    return tr({
        "unavailable": "Recorded path unavailable",
        "path_present": "Recorded path present",
        "not_checked": "Location not checked",
    }[status])


class EvidenceLocations(QDialog):
    """Read-only check of the locations registered in a case, including memory and AD1."""

    def __init__(self, parent: QWidget, evidence: list[Evidence]) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("Evidence locations…"))
        self.resize(820, 480)
        self.evidence = evidence
        self.table = FilterTable([("id", "ID"), ("format", "Format"), ("path", "Path"),
                                  ("location", "Location status")])
        self.check = QPushButton(tr("Check recorded paths"))
        self.check.setAutoDefault(False)
        self.check.setEnabled(bool(evidence))
        self.check.clicked.connect(self.refresh)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        lay = QVBoxLayout(self)
        lay.addWidget(label(tr("EVIDENCE_LOCATION_HINT"), "muted"))
        lay.addWidget(self.check)
        lay.addWidget(self.table, 1)
        lay.addWidget(buttons)
        self._show(False)
        self.table.view.setColumnWidth(2, 380)

    def _show(self, check: bool) -> None:
        self.table.set_rows([
            {"id": ev.id, "format": printable(ev.format), "path": printable(ev.path),
             "location": location_status(path_availability(ev.path) if check else "not_checked")}
            for ev in self.evidence
        ])

    def refresh(self) -> None:
        self._show(True)
