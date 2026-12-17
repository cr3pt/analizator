# FILE: src/analizator/gui/filter_popup.py
"""Excel-style value picker for one table column: search box, check list with counts (T-040i).

With search text, OK keeps only the checked values among the matches (as in Excel); without it,
OK keeps every checked value. Only the first MAX_ITEMS matches are listed, but "Select all" and the
search result cover all of them. Values come from evidence: shown as plain text, never markup.
"""
from collections.abc import Sequence
from html import escape

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from analizator.gui.column_filter import EMPTY, search
from analizator.gui.i18n import tr

MAX_ITEMS = 2000
MAX_LABEL = 200
VALUE_ROLE = Qt.ItemDataRole.UserRole


def evidence_tooltip(text: str) -> str:
    """Qt auto-detects rich tooltips and has no PlainText flag for them."""
    if "<" not in text and "&" not in text:
        return text
    return "<qt>" + escape(text).replace("\n", "<br>") + "</qt>"


def item_label(value: str, count: int) -> str:
    text = value if value != EMPTY else tr("(empty)")
    text = text if len(text) <= MAX_LABEL else text[:MAX_LABEL] + "..."
    return f"{text}  ({count})"


class FilterPopup(QDialog):
    def __init__(self, title: str, choices: Sequence[tuple[str, int]], allowed: frozenset[str] | None,
                 parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("Filter: {}").format(title))
        self.counts = dict(choices)
        self.values = [v for v, _ in choices]
        self.checked = set(self.values) if allowed is None else set(self.values) & allowed
        self.found: list[str] = self.values
        self.found_checked: set[str] = set()
        self.cleared = False
        self.sort: bool | None = None  # True = descending, False = ascending, None = no change
        self.search = QLineEdit()
        self.search.setPlaceholderText(tr("Search values"))
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self._search)
        self.all_box = QCheckBox(tr("(Select all)"))
        self.all_box.clicked.connect(self._select_all)
        self.list = QListWidget()
        self.list.setUniformItemSizes(True)
        self.list.itemChanged.connect(self._toggled)
        self.more = QLabel("")
        self.more.setTextFormat(Qt.TextFormat.PlainText)
        clear = QPushButton(tr("Clear filter"))
        clear.clicked.connect(self._clear)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.addButton(clear, QDialogButtonBox.ButtonRole.ResetRole)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        sort_row = QHBoxLayout()
        for label, desc in (("Sort ascending", False), ("Sort descending", True)):
            button = QPushButton(tr(label))
            button.clicked.connect(lambda _c=False, d=desc: self._sort(d))
            sort_row.addWidget(button)
        lay = QVBoxLayout(self)
        lay.addLayout(sort_row)
        for w in (self.search, self.all_box, self.list, self.more, buttons):
            lay.addWidget(w)
        self.resize(380, 460)
        self._fill()

    # -- state --------------------------------------------------------------------------------
    def _current(self) -> set[str]:
        return self.found_checked if self.search.text().strip() else self.checked

    def _search(self, text: str) -> None:
        self.found = search(self.values, text)
        self.found_checked = set(self.found)  # Excel: a new search starts with all matches checked
        self._fill()

    def _select_all(self, on: bool) -> None:
        current = self._current()
        if on:
            current.update(self.found)
        else:
            current.difference_update(self.found)
        self._fill()

    def _toggled(self, item: QListWidgetItem) -> None:
        value = item.data(VALUE_ROLE)
        if item.checkState() == Qt.CheckState.Checked:
            self._current().add(value)
        else:
            self._current().discard(value)
        self._sync_all_box()

    def _sort(self, descending: bool) -> None:
        self.sort = descending
        self.accept()

    def _clear(self) -> None:
        self.cleared = True
        self.accept()

    # -- view ---------------------------------------------------------------------------------
    def _fill(self) -> None:
        current = self._current()
        self.list.blockSignals(True)
        self.list.clear()
        for value in self.found[:MAX_ITEMS]:
            item = QListWidgetItem(item_label(value, self.counts[value]))
            item.setData(VALUE_ROLE, value)
            item.setToolTip(evidence_tooltip(value[:2000]))
            item.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsUserCheckable)
            item.setCheckState(Qt.CheckState.Checked if value in current else Qt.CheckState.Unchecked)
            self.list.addItem(item)
        self.list.blockSignals(False)
        hidden = len(self.found) - MAX_ITEMS
        self.more.setText(tr("{} more values: narrow with search").format(hidden) if hidden > 0 else "")
        self.more.setVisible(hidden > 0)
        self._sync_all_box()

    def _sync_all_box(self) -> None:
        current = self._current()
        self.all_box.setChecked(bool(self.found) and all(v in current for v in self.found))

    # -- result -------------------------------------------------------------------------------
    def selection(self) -> frozenset[str] | None:
        """Allowed values after OK; None = no filter on this column."""
        if self.cleared:
            return None
        chosen = (self.found_checked & set(self.found)) if self.search.text().strip() else self.checked
        return None if chosen >= set(self.values) else frozenset(chosen)
