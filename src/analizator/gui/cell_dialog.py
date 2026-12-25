# FILE: src/analizator/gui/cell_dialog.py
"""Read-only inspector: structured fields first, original cell and whole row separately."""
import json
from collections.abc import Callable, Sequence
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtGui import QFontDatabase, QGuiApplication
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QHeaderView,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTabWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from analizator.commands_fs import printable
from analizator.gui.column_filter import cell
from analizator.gui.filter_popup import evidence_tooltip
from analizator.gui.i18n import tr

MAX_PARSE = 256 * 1024
MAX_VIEW = 256 * 1024
MAX_NODES = 800
MAX_DEPTH = 10
FIELD_VALUE = Qt.ItemDataRole.UserRole
LABELS = {
    "computer": "Computer", "channel": "Channel", "event_id": "Event ID", "eventid": "Event ID",
    "record_id": "Record ID", "eventrecordid": "Record ID", "provider": "Provider", "user": "User",
    "rule_id": "Rule ID", "title": "Title", "severity": "Severity", "url": "URL", "path": "Path",
    "sha256": "SHA-256", "fields": "Event fields", "source_time": "Source clock", "cmd": "Command",
    "command": "Command", "commandline": "Command line", "system": "System", "eventdata": "Event data",
}


def _safe(text: str, limit: int = MAX_VIEW) -> str:
    sample = "\n".join(printable(line) for line in text[:limit].split("\n"))
    return sample + ("\n\n" + tr("Display limit reached. Copy original for the complete cell.") if len(text) > limit else "")


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("ambiguous object keys")
    return value


def structured(value: str) -> dict[str, Any] | list[Any] | None:
    if len(value) > MAX_PARSE or value.lstrip()[:1] not in ("{", "["):
        return None
    try:
        # A duplicate-key object cannot be represented faithfully by field rows.
        result = json.loads(value, object_pairs_hook=_unique_pairs)
    except (ValueError, RecursionError):
        return None
    return result if isinstance(result, (dict, list)) else None


def full_text(value: str) -> str:
    """Safe, bounded pretty-printed JSON for the row view, not an export format."""
    data = structured(value)
    if data is not None:
        try:
            return _safe(json.dumps(data, ensure_ascii=False, indent=2))
        except RecursionError:
            pass
    return _safe(value)


def row_text(row: dict[str, Any], columns: Sequence[tuple[str, str]]) -> str:
    timing = (("timestamp_basis", "Timestamp basis"), ("timestamp_precision_ns", "Event time resolution"),
              ("source_precision_ns", "Source clock resolution"))
    shown = [*columns, *((key, label) for key, label in timing if key in row and key not in dict(columns))]
    return _safe("\n\n".join(f"{tr(header)}:\n{full_text(cell(row, key))}" for key, header in shown))


def _viewer(text: str = "") -> QPlainTextEdit:
    view = QPlainTextEdit()
    view.setReadOnly(True)
    view.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
    view.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
    view.setPlainText(text)
    return view


class FieldView(QSplitter):
    """Expand objects/arrays and inspect one value without JSON syntax or rich-text rendering."""

    def __init__(self, value: dict[str, Any] | list[Any]) -> None:
        super().__init__(Qt.Orientation.Vertical)
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels([tr("Field"), tr("Value")])
        self.tree.setAlternatingRowColors(True)
        self.tree.setUniformRowHeights(True)
        self.tree.header().setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        self.tree.setColumnWidth(0, 250)
        self.tree.setAccessibleName(tr("Structured fields"))
        self.value = _viewer()
        self.value.setAccessibleName(tr("Selected field value"))
        self.addWidget(self.tree)
        self.addWidget(self.value)
        self.setSizes([320, 140])
        self._budget = MAX_NODES
        self.limited = False
        self._append(self.tree.invisibleRootItem(), value, 0)
        self.tree.itemSelectionChanged.connect(self._selection)
        self.tree.expandToDepth(0)
        self.tree.setCurrentItem(self.tree.topLevelItem(0))

    def _append(self, parent: QTreeWidgetItem, value: dict[str, Any] | list[Any], depth: int) -> None:
        if depth >= MAX_DEPTH and value:
            self.limited = True
            return
        items = value.items() if isinstance(value, dict) else enumerate(value, start=1)
        for key, entry in items:
            if self._budget <= 0:
                self.limited = True
                return
            self._budget -= 1
            if type(key) is int:
                display = raw_key = f"[{key}]"
            else:
                raw_key = _safe(key, 1024).replace("\n", " ↵ ")
                display = tr(LABELS[key.casefold()]) if key.casefold() in LABELS else raw_key
            nested = isinstance(entry, (dict, list))
            if nested:
                description = tr("Object ({})" if isinstance(entry, dict) else "List ({})").format(len(entry))
            elif isinstance(entry, str):
                description = _safe(entry, 16384) if entry else tr("(empty)")
            else:
                description = json.dumps(entry, ensure_ascii=True)
            short = description[:180].replace("\n", " ↵ ") + ("…" if len(description) > 180 else "")
            row = QTreeWidgetItem(parent, [display, short])
            row.setData(1, FIELD_VALUE, description)
            if raw_key:
                row.setToolTip(0, evidence_tooltip(raw_key))
            if nested:
                self._append(row, entry, depth + 1)

    def _selection(self) -> None:
        item = self.tree.currentItem()
        self.value.setPlainText(item.data(1, FIELD_VALUE) if item else "")


class CellDialog(QDialog):
    def __init__(self, row: dict[str, Any], key: str, columns: Sequence[tuple[str, str]],
                 show_file: Callable[[], bool] | None = None, parent: QWidget | None = None,
                 *, source: dict[str, Any] | None = None) -> None:
        super().__init__(parent)
        header = dict(columns).get(key, key)
        self.setWindowTitle(tr(header))
        self.original = cell(row, key)
        content = structured(self.original)
        self.fields = FieldView(content) if content else None
        self.cell_view = _viewer(_safe(self.original))
        self.row_view = _viewer(row_text(row, columns))
        self.tabs = QTabWidget()
        self.source = FieldView(source) if source else None
        if self.source is not None:
            self.tabs.addTab(self.source, tr("Evidence provenance"))
            self.source.tree.expandToDepth(1)
        if self.fields is not None:
            self.tabs.addTab(self.fields, tr("Structured fields"))
        self.tabs.addTab(self.cell_view, tr("Original JSON") if content is not None else tr(header))
        self.tabs.addTab(self.row_view, tr("Whole row"))
        self.note = QLabel("")
        self.note.setTextFormat(Qt.TextFormat.PlainText)
        self.note.setWordWrap(True)
        if self.fields is not None and self.fields.limited:
            self.note.setText(tr("Some fields are not shown. See Original JSON for the source."))
        self.note.setVisible(bool(self.note.text()))
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        copy = QPushButton(tr("Copy"))
        copy.clicked.connect(self.copy)
        buttons.addButton(copy, QDialogButtonBox.ButtonRole.ActionRole)
        original = QPushButton(tr("Copy original"))
        original.clicked.connect(self.copy_original)
        buttons.addButton(original, QDialogButtonBox.ButtonRole.ActionRole)
        self.reference_button = None
        ident = row.get("id")
        if self.source is not None and type(ident) is int and ident > 0:
            self.reference_button = QPushButton(tr("Copy case reference"))
            self.reference_button.setToolTip(tr("Works only within this case. Does not include a file path."))
            self.reference_button.clicked.connect(
                lambda: QGuiApplication.clipboard().setText(f"artifact:{ident}"))
            buttons.addButton(self.reference_button, QDialogButtonBox.ButtonRole.ActionRole)
        if show_file is not None:
            self.show_button = QPushButton(tr("Show file"))
            self.show_button.clicked.connect(lambda: self._show_file(show_file))
            buttons.addButton(self.show_button, QDialogButtonBox.ButtonRole.ActionRole)
        lay = QVBoxLayout(self)
        heading = " · ".join(_safe(cell(row, part), 96) for part in ("id", "module", "kind") if cell(row, part))
        if heading:
            context = QLabel(heading)
            context.setTextFormat(Qt.TextFormat.PlainText)
            lay.addWidget(context)
        lay.addWidget(self.tabs)
        lay.addWidget(self.note)
        lay.addWidget(buttons)
        self.resize(760, 500)

    def copy(self) -> str:
        """Copy the selected text, or the value in the displayed pane."""
        view = self.tabs.currentWidget()
        if isinstance(view, FieldView):
            view = view.value
        assert isinstance(view, QPlainTextEdit)
        text = view.textCursor().selectedText().replace(" ", "\n") or view.toPlainText()
        QGuiApplication.clipboard().setText(text)
        return text

    def copy_original(self) -> str:
        """Copy the complete source cell without parsing, truncation or formatting."""
        QGuiApplication.clipboard().setText(self.original)
        return self.original

    def _show_file(self, show_file: Callable[[], bool]) -> None:
        if show_file():
            self.accept()
        else:
            self.note.setText(tr("The file is not in the opened volume."))
            self.note.setVisible(True)
