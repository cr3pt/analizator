"""Read-only AD1 browser outside the active case and disk session."""

import sqlite3
from collections import defaultdict
from collections.abc import Callable
from contextlib import closing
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
from analizator.detect.hashlist import HashDB, Match
from analizator.gui.dialogs import pick_open
from analizator.gui.i18n import tr
from analizator.gui.model import hexdump
from analizator.gui.open_task import OpenCancelled, run_open
from analizator.hashing import Digests
from analizator.isolated_ad1 import IsolatedAD1, LogicalItem
from analizator.worker.open_progress import current_progress

_KEY = Qt.ItemDataRole.UserRole
_PAGE = 16384


_RANK = {"bad": 0, "info": 1, "good": 2}


def compare_streams(path: str, digests: dict[int, Digests]) -> dict[int, list[Match]]:
    """Compare already computed hashes without reopening the evidence."""
    progress = current_progress()
    hits: dict[int, list[Match]] = {}
    remaining = 100_000
    text_budget = 16 << 20
    with closing(HashDB(path, readonly=True)) as db:
        for key, digest in digests.items():
            if progress and progress.cancelled():
                raise OpenCancelled(tr("cancelled"))
            matches: list[Match] = []
            for value in (digest.sha256, digest.sha1, digest.md5):
                for match in db.iter_lookup(value):
                    if progress and progress.cancelled():
                        raise OpenCancelled(tr("cancelled"))
                    if (
                        match.disposition not in _RANK
                        or not isinstance(match.list, str)
                        or (match.label is not None and not isinstance(match.label, str))
                    ):
                        raise ValueError(tr("Invalid hash database"))
                    remaining -= 1
                    text_budget -= len(match.list) + len(match.label or "")
                    if remaining < 0 or text_budget < 0:
                        raise ValueError(tr("Too many hash matches"))
                    matches.append(match)
            if matches:
                hits[key] = sorted(matches, key=lambda m: _RANK[m.disposition])
    return dict(sorted(hits.items(), key=lambda pair: _RANK[pair[1][0].disposition]))


class AD1Files(QDialog):
    def __init__(self, parent: QWidget, image: IsolatedAD1, log: Callable[[str], None]):
        super().__init__(parent)
        self.image = image
        self.log = log
        self.setWindowTitle(f"AD1 · {tr('Files')} · {tr('PREVIEW_ONLY')}")
        self.resize(1120, 680)
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels([tr("Name"), tr("Size"), tr("Type"), "ID"])
        self.tree.setColumnWidth(0, 240)
        self.tree.setUniformRowHeights(True)
        self.children_by_key: dict[int, list[LogicalItem]] = defaultdict(list)
        self.items: dict[int, LogicalItem] = {}
        for item in image.items:
            self.items[item.key] = item
            self.children_by_key[item.parent].append(item)
        self.nodes: dict[int, QTreeWidgetItem] = {}
        self._populate(self.tree.invisibleRootItem(), 0)
        self.tree.itemExpanded.connect(self._expand)
        self.hex = QPlainTextEdit()
        self.hex.setReadOnly(True)
        self.hex.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.hex.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        split = QSplitter()
        split.addWidget(self.tree)
        split.addWidget(self.hex)
        split.setSizes([440, 680])
        layout = QVBoxLayout(self)
        layout.addWidget(
            QLabel(tr("Outside the case. File hashes do not verify the entire image."))
        )
        layout.addWidget(split)
        self.digests: dict[int, Digests] = {}
        self.hash_text = QPlainTextEdit()
        self.hash_text.setReadOnly(True)
        self.hash_text.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        self.hash_text.setMaximumHeight(96)
        self.hash_text.hide()
        layout.addWidget(self.hash_text)
        self.hits: dict[int, list[Match]] = {}
        self.hit_keys: list[int] = []
        self.compare = QPushButton(tr("Compare with hash database"))
        self.compare.setEnabled(False)
        self.compare.clicked.connect(self._compare)
        self.next_hit = QPushButton(tr("Next match"))
        self.next_hit.setEnabled(False)
        self.next_hit.clicked.connect(self._jump)
        self.status = QLabel()
        self.status.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(self.status)
        row = QHBoxLayout()
        layout.addLayout(row)
        self.preview = QPushButton(tr("Preview"))
        self.previous = QPushButton(tr("Previous"))
        self.next_page = QPushButton(tr("Next"))
        self.scan = QPushButton(tr("Hash all streams"))
        self.scan.clicked.connect(self._scan)
        for button in (
            self.preview,
            self.previous,
            self.next_page,
            self.scan,
            self.compare,
            self.next_hit,
        ):
            button.setAutoDefault(False)
            row.addWidget(button)
        self.selected: LogicalItem | None = None
        self.tree.currentItemChanged.connect(self._select)
        self.preview.clicked.connect(lambda: self._read(0))
        self.previous.clicked.connect(lambda: self._read(self.offset - _PAGE))
        self.next_page.clicked.connect(lambda: self._read(self.offset + _PAGE))
        self._select(None)

    def _populate(self, parent: QTreeWidgetItem, key: int) -> None:
        for item in self.children_by_key.pop(key, []):
            kind = tr("Folder") if item.kind == 5 else f"{tr('File')} ({item.kind})"
            size = "" if item.kind == 5 else str(item.size)
            node = QTreeWidgetItem(parent, [printable(item.name), size, kind, str(item.key)])
            self.nodes[item.key] = node
            node.setData(0, _KEY, item.key)
            if item.key in self.children_by_key:
                node.setChildIndicatorPolicy(QTreeWidgetItem.ChildIndicatorPolicy.ShowIndicator)

    def _expand(self, node: QTreeWidgetItem) -> None:
        self._populate(node, node.data(0, _KEY))

    def _select(self, node: QTreeWidgetItem | None) -> None:
        self.hex.clear()
        self.offset = 0
        self.selected = self.items[node.data(0, _KEY)] if node is not None else None
        self.preview.setEnabled(
            self.selected is not None and self.selected.kind != 5 and self.selected.size > 0
        )
        self._show_hashes()
        self.previous.setEnabled(False)
        self.next_page.setEnabled(False)

    def _show_hashes(self) -> None:
        digest = self.digests.get(self.selected.key) if self.selected else None
        self.hash_text.setVisible(digest is not None)
        if not digest or not self.selected:
            self.hash_text.clear()
            return
        lines = [
            " · ".join((hit.disposition, hit.algo, printable(hit.list), printable(hit.label or "")))
            for hit in self.hits.get(self.selected.key, [])
        ]
        lines.extend(
            (f"MD5     {digest.md5}", f"SHA-1   {digest.sha1}", f"SHA-256 {digest.sha256}")
        )
        self.hash_text.setPlainText("\n".join(lines))

    def _reset_matches(self) -> None:
        self.hits.clear()
        self.hit_keys.clear()
        self.next_hit.setEnabled(False)
        self.status.clear()
        self._show_hashes()

    def _compare(self) -> None:
        path = pick_open(self, tr("Hash database (hashdb-import):"))
        if not path:
            return
        self._reset_matches()
        try:
            self.hits = run_open(
                self,
                tr("Compare with hash database"),
                partial(compare_streams, path, self.digests),
                self.log,
            )
        except OpenCancelled:
            return
        except (sqlite3.Error, OSError, ValueError, RuntimeError) as exc:
            self.status.setText(printable(str(exc)))
            return
        self.hit_keys = list(self.hits)
        self.status.setText(tr("Matched streams") + f" · {len(self.hits)} / {len(self.digests)}")
        self.next_hit.setEnabled(len(self.hits) > 1)
        self.hit_index = -1
        self._jump()

    def _jump(self) -> None:
        if not self.hit_keys:
            return
        self.hit_index = (self.hit_index + 1) % len(self.hit_keys)
        key = self.hit_keys[self.hit_index]
        ancestors = []
        parent = self.items[key].parent
        while parent:
            ancestors.append(parent)
            parent = self.items[parent].parent
        for parent in reversed(ancestors):
            self.nodes[parent].setExpanded(True)
        self.tree.setCurrentItem(self.nodes[key])
        self.tree.scrollToItem(self.nodes[key])
        self._show_hashes()

    def _scan(self) -> None:
        self.digests.clear()
        self.compare.setEnabled(False)
        self._reset_matches()
        self.scan.setText(tr("Hash all streams"))
        try:
            self.digests = run_open(self, tr("Hash all streams"), self.image.hash_streams, self.log)
        except OpenCancelled:
            return
        except (OSError, RuntimeError, ValueError) as exc:
            self.hash_text.setPlainText(printable(str(exc)))
            self.hash_text.show()
            return
        self.compare.setEnabled(bool(self.digests))
        self.scan.setText(f"{tr('Hash all streams')} ({len(self.digests)})")
        self._show_hashes()

    def _read(self, start: int) -> None:
        item = self.selected
        if item is None or item.kind == 5 or not 0 <= start < item.size:
            return
        try:
            raw = run_open(
                self,
                "AD1 · " + tr("Hex"),
                partial(self.image.read_at, item.key, start, _PAGE),
                self.log,
            )
        except OpenCancelled:
            return
        except (OSError, RuntimeError, ValueError) as exc:
            self._select(self.tree.currentItem())
            self.hex.setPlainText(printable(str(exc)))
            return
        if self.selected is item:
            self.hex.setPlainText(hexdump(raw, start))
            self.offset = start
            self.previous.setEnabled(start > 0)
            self.next_page.setEnabled(start + len(raw) < item.size)


def browse(parent: QWidget, path: str, log: Callable[[str], None]) -> None:
    with run_open(
        parent, "AD1 · " + tr("Files"), partial(IsolatedAD1, path), log, IsolatedAD1.close
    ) as image:
        dialog = AD1Files(parent, image, log)
        try:
            dialog.exec()
        finally:
            dialog.deleteLater()
