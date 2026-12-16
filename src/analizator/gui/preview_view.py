# FILE: src/analizator/gui/preview_view.py
"""Safe preview tab (T-044a): draws checked blocks from preview.validate, nothing else.

No Qt image reader, web view or rich text ever sees evidence bytes: images arrive as raw RGBA
pixels (QImage over a buffer, no decoder), text goes through setPlainText / QTableWidgetItem, and
every QLabel is forced to Qt.PlainText (QLabel would otherwise guess HTML).
"""
from typing import Any

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QFontDatabase, QImage, QPixmap
from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from analizator.gui.db_bar import DbBar
from analizator.gui.i18n import tr
from analizator.gui.inspect_tools import PreviewTable

FINDING_COLUMNS = ("Severity", "Finding", "Detail", "Location")


def plain_label(text: str, bold: bool = False) -> QLabel:
    label = QLabel()
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setText(text)
    label.setWordWrap(True)
    label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    if bold:
        font = label.font()
        font.setBold(True)
        label.setFont(font)
    return label


def table(columns: list[str], rows: list[list[Any]]) -> QTableWidget:
    view = PreviewTable(len(rows), columns)
    view.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
    view.setAlternatingRowColors(True)
    for r, row in enumerate(rows):
        for c, value in enumerate(row[:len(columns)]):
            view.setItem(r, c, QTableWidgetItem("" if value is None else str(value)))
    view.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
    view.resizeColumnsToContents()
    view.setMinimumHeight(min(400, 30 + 24 * len(rows)))
    return view


def image_label(block: dict[str, Any]) -> QLabel:
    w, h = block["width"], block["height"]
    img = QImage(block["rgba"], w, h, w * 4, QImage.Format.Format_RGBA8888).copy()  # own the pixels
    label = QLabel()
    label.setPixmap(QPixmap.fromImage(img))
    label.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
    return label


def block_widget(block: dict[str, Any]) -> QWidget:
    t = block["type"]
    if t == "text":
        view = QPlainTextEdit()
        view.setReadOnly(True)
        view.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        view.setPlainText(block["text"])
        view.setMinimumHeight(300)
        return view
    if t == "properties":
        return table([tr("Property"), tr("Value")], block["items"])
    if t == "table":
        return table(block["columns"], block["rows"])
    if t == "findings":
        rows = [[f["severity"], f["kind"], f["detail"], f["location"]] for f in block["items"]]
        return table([tr(c) for c in FINDING_COLUMNS], rows)
    if t == "image":
        return image_label(block)
    return plain_label(block.get("message", ""))


class PreviewView(QWidget):
    """requested(plugin, page): another plugin or page; browse(plugin, page, offset, query): rows/SQL."""

    requested = Signal(str, int)
    browse = Signal(str, int, int, str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.plugin_box = QComboBox()
        self.prev_btn, self.next_btn = QPushButton(tr("Previous")), QPushButton(tr("Next"))
        self.page_label = plain_label("")
        self.status = plain_label(tr("Select a file to preview it safely."))
        bar = QHBoxLayout()
        bar.addWidget(plain_label(tr("View as:")))
        bar.addWidget(self.plugin_box)
        bar.addStretch(1)
        for w in (self.prev_btn, self.page_label, self.next_btn):
            bar.addWidget(w)
        self.body = QWidget()
        self.body_layout = QVBoxLayout(self.body)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setWidget(self.body)
        layout = QVBoxLayout(self)
        layout.addLayout(bar)
        self.db_bar = DbBar()
        layout.addWidget(self.db_bar)
        layout.addWidget(self.status)
        layout.addWidget(scroll, 1)
        self._page, self._pages = 0, 1
        self.plugin_box.activated.connect(lambda _i: self.requested.emit(self.plugin(), 0))
        self.prev_btn.clicked.connect(lambda: self.requested.emit(self.plugin(), self._page - 1))
        self.next_btn.clicked.connect(lambda: self.requested.emit(self.plugin(), self._page + 1))
        self.db_bar.browse.connect(lambda offset, query: self.browse.emit(self.plugin(), self._page, offset, query))
        self.clear()

    def plugin(self) -> str:
        return str(self.plugin_box.currentData() or "auto")

    def clear(self, message: str = "") -> None:
        while self.body_layout.count():
            item = self.body_layout.takeAt(0)
            widget = None if item is None else item.widget()
            if widget is not None:
                widget.hide()  # deleteLater waits for the event loop; never draw stale blocks meanwhile
                widget.deleteLater()
        self.status.setText(message or tr("Select a file to preview it safely."))
        self.plugin_box.clear()
        self.db_bar.reset()
        self._page, self._pages = 0, 1
        for w in (self.prev_btn, self.next_btn, self.page_label):
            w.setVisible(False)

    def show_preview(self, preview: Any) -> None:
        self.clear(tr("Decoded in the sandbox; shown as plain text, tables and raw pixels."))
        self.plugin_box.addItem(tr("automatic") + (f" ({preview.plugin})" if preview.plugin else ""), "auto")
        for name in preview.choices:
            self.plugin_box.addItem(name, name)
        for block in preview.blocks:
            if block["type"] == "nav":
                self._set_nav(block)
                continue
            if block["type"] == "cursor":
                self.db_bar.show_cursor(block)
                continue
            if block.get("title"):
                self.body_layout.addWidget(plain_label(block["title"], bold=True))
            self.body_layout.addWidget(block_widget(block))
        self.body_layout.addStretch(1)

    def select_plugin(self, name: str) -> None:
        i = self.plugin_box.findData(name)
        if i >= 0:
            self.plugin_box.setCurrentIndex(i)

    def _set_nav(self, block: dict[str, Any]) -> None:
        self._page, self._pages = block["page"], block["pages"]
        self.page_label.setText(f"{block['label']} {self._page + 1} / {self._pages}")
        self.prev_btn.setEnabled(self._page > 0)
        self.next_btn.setEnabled(self._page + 1 < self._pages)
        for w in (self.prev_btn, self.next_btn, self.page_label):
            w.setVisible(True)
