"""Inspect a logical EWF tree and verified reads without changing the open case."""
from collections import defaultdict
from functools import partial

from PySide6.QtCore import Qt
from PySide6.QtGui import QFontDatabase
from PySide6.QtWidgets import (
    QDialog,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from analizator.cli_output import printable
from analizator.gui.i18n import tr
from analizator.gui.model import hexdump
from analizator.gui.open_task import OpenCancelled, run_open
from analizator.isolated_logical_ewf import IsolatedLogicalEwf

_PAGE = 16 << 10
_KEY = Qt.ItemDataRole.UserRole
_STORAGE = {"stream": "Readable stream", "empty_stream": "Empty stream",
            "no_stream": "Node without a confirmed stream", "unavailable": "Stream unavailable"}


class LogicalEwfFiles(QDialog):
    def __init__(self, parent: QWidget, image: IsolatedLogicalEwf, log) -> None:
        super().__init__(parent)
        self.image, self.log = image, log
        self.setWindowTitle(f"{image.label} · {tr('Files')} · {tr('PREVIEW_ONLY')}")
        self.resize(1020, 620)
        self.by_id = {entry.index: entry for entry in image.entries}
        self.by_parent = defaultdict(list)
        for entry in self.by_id.values():
            self.by_parent[entry.index[:-1]].append(entry)
        self.tree = QTreeWidget()
        self.tree.setUniformRowHeights(True)
        self.tree.setHeaderLabels([tr("Name"), tr("Size"), tr("Type"), "ID"])
        self.tree.setColumnWidth(0, 270)
        self.tree.itemExpanded.connect(self._expand)
        self.tree.currentItemChanged.connect(self._select)
        self.content = QPlainTextEdit(readOnly=True)
        self.content.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.content.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        actions = QHBoxLayout()
        self.preview = QPushButton(tr("Preview"), autoDefault=False)
        self.prev = QPushButton(tr("Previous"), autoDefault=False)
        self.next = QPushButton(tr("Next"), autoDefault=False)
        self.hashes = QPushButton(tr("Hash selected stream"), autoDefault=False)
        self.preview.clicked.connect(lambda: self._read(0))
        self.prev.clicked.connect(lambda: self._read(self.offset - _PAGE))
        self.next.clicked.connect(lambda: self._read(self.offset + _PAGE))
        self.hashes.clicked.connect(self._hash)
        for action in (self.preview, self.prev, self.next, self.hashes):
            actions.addWidget(action)
        split = QSplitter()
        split.addWidget(self.tree)
        split.addWidget(self.content)
        split.setSizes([470, 560])
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel(tr("Outside the case. File hashes do not verify the entire image.")))
        layout.addWidget(split)
        layout.addLayout(actions)
        self._populate(self.tree.invisibleRootItem(), ())
        self._select(None)

    def _populate(self, parent, index) -> None:
        for entry in self.by_parent.pop(index, []):
            key = ".".join(map(str, entry.index))
            node = QTreeWidgetItem(parent, [printable(entry.name), str(entry.size), tr(_STORAGE[entry.storage]), key])
            node.setData(0, _KEY, key)
            if entry.children:
                node.setChildIndicatorPolicy(QTreeWidgetItem.ChildIndicatorPolicy.ShowIndicator)

    @staticmethod
    def _key(node) -> tuple[int, ...]:
        return tuple(map(int, node.data(0, _KEY).split(".")))

    def _expand(self, node) -> None:
        self._populate(node, self._key(node))

    def _select(self, node, *_previous) -> None:
        self.selected = self.by_id[self._key(node)] if node is not None else None
        self.offset = 0
        self.content.clear()
        self.preview.setEnabled(self.selected is not None and self.selected.storage == "stream")
        self.hashes.setEnabled(self.selected is not None and self.selected.storage in ("stream", "empty_stream"))
        self.prev.setEnabled(False)
        self.next.setEnabled(False)

    def _read(self, start: int) -> None:
        item = self.selected
        if item is None or item.storage != "stream" or not 0 <= start < item.size:
            return
        try:
            raw = run_open(self, tr("Preview"), partial(self.image.read_at, item.index, start, _PAGE), self.log)
        except OpenCancelled:
            return
        except (OSError, ValueError, RuntimeError) as exc:
            self.content.setPlainText(printable(str(exc)))
            return
        if self.selected is item:
            self.content.setPlainText(hexdump(raw, start))
            self.offset = start
            self.prev.setEnabled(start > 0)
            self.next.setEnabled(start + len(raw) < item.size)

    def _hash(self) -> None:
        item = self.selected
        if item is None or item.storage not in ("stream", "empty_stream"):
            return
        try:
            value = run_open(self, tr("Hash selected stream"), partial(self.image.digest, item.index), self.log)
        except OpenCancelled:
            return
        except (OSError, ValueError, RuntimeError) as exc:
            self.content.setPlainText(printable(str(exc)))
            return
        if self.selected is item:
            self.content.setPlainText(f"MD5      {value.md5}\nSHA-1    {value.sha1}\nSHA-256  {value.sha256}")
            self.prev.setEnabled(False)
            self.next.setEnabled(False)


def browse(parent: QWidget, path: str, log) -> None:
    with run_open(parent, "L01/Lx01 · " + tr("Files"), partial(IsolatedLogicalEwf, path),
                  log, IsolatedLogicalEwf.close) as image:
        dialog = LogicalEwfFiles(parent, image, log)
        try:
            dialog.exec()
        finally:
            dialog.deleteLater()
