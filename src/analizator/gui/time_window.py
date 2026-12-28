"""Saved-finding time window and its independently adjustable bounds."""
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from PySide6.QtCore import QSignalBlocker, Qt
from PySide6.QtWidgets import QHBoxLayout, QLabel, QPushButton, QSpinBox, QWidget

from analizator.gui.datefilter import NS, DateRule
from analizator.gui.i18n import tr
from analizator.timeutil import to_iso

DEFAULT_SECONDS = 5
MAX_SECONDS = 2**31 - 1


def finding_time(row: dict[str, Any]) -> int | None:
    """Only the saved, normalized event time; never parse the displayed local clock."""
    stamp = row.get("ts_ns")
    if type(stamp) is not int or not -(2**63) <= stamp < 2**63:
        return None
    if row.get("source_time") and not row.get("source_time_utc"):
        return None
    return stamp


@dataclass(frozen=True, slots=True)
class TimeWindow:
    anchor_ns: int
    before: int = DEFAULT_SECONDS
    after: int = DEFAULT_SECONDS

    def rule(self) -> DateRule:
        return DateRule("any", "between", self.anchor_ns - self.before * NS, self.anchor_ns + self.after * NS)


class TimeWindowBar(QWidget):
    def __init__(self, resize: Callable[[int, int], None], clear: Callable[[], None], parent: QWidget) -> None:
        super().__init__(parent)
        self.anchor = QLabel(self)
        self.anchor.setTextFormat(Qt.TextFormat.PlainText)
        self.before, self.after = QSpinBox(self), QSpinBox(self)
        buttons = QHBoxLayout(self)
        buttons.setContentsMargins(0, 0, 0, 0)
        buttons.addWidget(self.anchor)
        for spin, name in ((self.before, "Seconds before"), (self.after, "Seconds after")):
            label = QLabel(tr(name), self)
            label.setBuddy(spin)
            spin.setAccessibleName(tr(name))
            spin.setRange(0, MAX_SECONDS)
            spin.setSingleStep(1)
            spin.setKeyboardTracking(False)
            spin.valueChanged.connect(lambda _: resize(self.before.value(), self.after.value()))
            buttons.addWidget(label)
            buttons.addWidget(spin)
        reset = QPushButton(tr("Clear time window"), self)
        reset.clicked.connect(clear)
        buttons.addWidget(reset)
        buttons.addStretch(1)
        self.hide()

    def set_window(self, window: TimeWindow | None) -> None:
        self.setVisible(window is not None)
        if window is None:
            self.anchor.clear()
            return
        self.anchor.setText(tr("Saved results around {}").format(to_iso(window.anchor_ns)))
        with QSignalBlocker(self.before), QSignalBlocker(self.after):
            self.before.setValue(window.before)
            self.after.setValue(window.after)
