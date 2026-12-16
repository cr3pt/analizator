# FILE: src/analizator/gui/datefilter_bar.py
"""Date filter bar shared by the Files tab and the timeline (T-063a); logic in gui/datefilter.py.

Field (created / modified / ...), operator (before / after / between), one or two bounds typed or
picked from a calendar, and the reference time that relative bounds ("48h") count back from.
"""
from collections.abc import Callable

from PySide6.QtCore import QDate, Qt, Signal
from PySide6.QtWidgets import (
    QCalendarWidget,
    QComboBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMenu,
    QPushButton,
    QToolButton,
    QVBoxLayout,
    QWidget,
    QWidgetAction,
)

from analizator.gui.datefilter import DateError, DateRule, make_rule, parse_when
from analizator.gui.i18n import tr
from analizator.timeutil import to_iso

FIELD_LABELS = {"any": "any date", "created": "created", "modified": "modified", "accessed": "accessed",
                "changed": "changed (metadata)"}
OP_LABELS = {"before": "before", "after": "after", "between": "between"}
SOURCE_LABELS = {"acquisition": "E01 acquisition", "file created": "image file created",
                 "file modified": "image file modified", "manual": "set by hand"}


class DateFilterBar(QWidget):
    changed = Signal()  # rule() changed (applied or cleared)

    def __init__(self, tz: Callable[[], str | None], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.tz = tz
        self.ref_ns: int | None = None
        self.ref_source = ""
        self._rule: DateRule | None = None
        self.error = ""
        self.field, self.op = QComboBox(), QComboBox()
        for box, labels in ((self.field, FIELD_LABELS), (self.op, OP_LABELS)):
            for key, label in labels.items():
                box.addItem(tr(label), key)
        self.first, self.second = QLineEdit(), QLineEdit()
        for edit in (self.first, self.second):
            edit.setPlaceholderText(tr("15.12.2026 [14:30] or 48h"))
            edit.setToolTip(tr("DATE_FILTER_HINT"))
            edit.setClearButtonEnabled(True)
            edit.returnPressed.connect(self.apply)
        self.and_label = _label(tr("and"))
        self.ref = _label("")
        set_ref = QPushButton(tr("Reference..."))
        set_ref.setToolTip(tr("Time that relative bounds such as 48h count from"))
        set_ref.clicked.connect(self._ask_reference)
        apply, clear = QPushButton(tr("Apply")), QPushButton(tr("Clear"))
        apply.clicked.connect(self.apply)
        clear.clicked.connect(self.clear)
        self.op.currentIndexChanged.connect(lambda _i: self._op_changed())
        top, self.buttons = QHBoxLayout(), QHBoxLayout()  # owners add their own buttons to self.buttons
        top.addWidget(_label(tr("Date:")))
        self.second_cal = _calendar(self.second)
        for w in (self.field, self.op, self.first, _calendar(self.first), self.and_label, self.second,
                  self.second_cal):
            top.addWidget(w)
        top.addStretch(1)
        self.buttons.addWidget(apply)
        self.buttons.addWidget(clear)
        self.buttons.addStretch(1)
        self.buttons.addWidget(self.ref)
        self.buttons.addWidget(set_ref)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addLayout(top)
        lay.addLayout(self.buttons)
        self._op_changed()
        self._show_ref()

    # -- state --------------------------------------------------------------------------------
    def rule(self) -> DateRule | None:
        return self._rule

    def set_reference(self, ns: int | None, source: str) -> None:
        self.ref_ns, self.ref_source = ns, source
        self._show_ref()

    def set_values(self, field: str, op: str, first: str, second: str = "") -> None:
        self.field.setCurrentIndex(self.field.findData(field))
        self.op.setCurrentIndex(self.op.findData(op))
        self.first.setText(first)
        self.second.setText(second)

    def apply(self) -> bool:
        """Parse the texts; a bad bound keeps the previous rule and shows the error as a tooltip."""
        try:
            rule = make_rule(self.field.currentData(), self.op.currentData(), self.first.text(),
                             self.second.text(), self.tz(), self.ref_ns)
        except DateError as exc:
            self.error = str(exc)
            self.first.setStyleSheet("border: 1px solid #c0392b;")
            self.first.setToolTip(self.error)
            return False
        self.error = ""
        self.first.setStyleSheet("")
        self.first.setToolTip(tr("DATE_FILTER_HINT"))
        self._rule = rule
        self.changed.emit()
        return True

    def clear(self) -> None:
        self.first.clear()
        self.second.clear()
        self._rule = None
        self.changed.emit()

    # -- view ---------------------------------------------------------------------------------
    def _op_changed(self) -> None:
        between = self.op.currentData() == "between"
        for w in (self.and_label, self.second, self.second_cal):
            w.setVisible(between)

    def tz_changed(self) -> None:
        """Literal bounds are read in the display time zone: re-read them."""
        self._show_ref()
        if self._rule is not None:
            self.apply()

    def _show_ref(self) -> None:
        if self.ref_ns is None:
            self.ref.setText(tr("reference: none"))
            return
        source = tr(SOURCE_LABELS.get(self.ref_source, self.ref_source))
        self.ref.setText(tr("reference: {} ({})").format(to_iso(self.ref_ns, self.tz())[:19], source))

    def _ask_reference(self) -> None:
        from analizator.gui.dialogs import ask_text, message

        current = "" if self.ref_ns is None else to_iso(self.ref_ns, self.tz())[:19].replace("T", " ")
        text = ask_text(self, tr("Reference time"), tr("Image acquisition time (DD.MM.YYYY HH:MM[:SS]):"),
                        current)
        if text is None or not text.strip():
            return
        try:
            ns = parse_when(text, self.tz())
        except DateError as exc:
            message(self, str(exc))
            return
        self.set_reference(ns, "manual")
        if self._rule is not None:
            self.apply()


def _label(text: str) -> QLabel:
    label = QLabel(text)
    label.setTextFormat(Qt.TextFormat.PlainText)
    return label


def _calendar(edit: QLineEdit) -> QToolButton:
    """Calendar button: the picked day goes into edit as DD.MM.YYYY, keeping a typed time."""
    button = QToolButton()
    button.setText("\U0001f4c5")
    button.setToolTip(tr("Pick a date"))
    button.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
    menu = QMenu(button)
    cal = QCalendarWidget()
    action = QWidgetAction(menu)
    action.setDefaultWidget(cal)
    menu.addAction(action)
    button.setMenu(menu)

    def picked(day: QDate) -> None:
        parts = edit.text().split()
        clock = parts[1] if len(parts) > 1 and ":" in parts[1] else ""
        edit.setText(f"{day.toString('dd.MM.yyyy')} {clock}".strip())
        menu.close()

    cal.clicked.connect(picked)
    return button

