# FILE: src/analizator/gui/file_tabs.py
"""Hex / Text / Metadata / Preview tabs of one evidence file (T-020c, T-044, T-062).

Used inside the Files tab and in the separate preview window (gui/preview_window.py). Evidence text is
always plain text; all parsing happens in the sandboxed worker through gui/model.Session.
"""
import sqlite3
from typing import Any

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QStackedWidget,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from analizator.artifacts.ntfs_badclus import is_badclus
from analizator.commands_fs import printable
from analizator.gui.dump_view import FIRST_CHUNK, DumpView, FileBytes, plain, viewer
from analizator.gui.i18n import tr
from analizator.gui.inspect_tools import FileHeader
from analizator.gui.model import Session, as_text, format_meta
from analizator.gui.preview_view import PreviewView

ERRORS = (OSError, ValueError, RuntimeError, sqlite3.Error)


def mail_format(preview: Any, path: str) -> str | None:
    """Store format of a previewed mail file, for the Mail tab; None for anything else."""
    if preview.plugin == "pst":
        props: dict[str, Any] = next((b for b in preview.blocks if b["type"] == "properties"), {"items": []})
        kind = dict((str(k), v) for k, v in props["items"]).get("type", "pst")
        return str(kind).lower() if str(kind).lower() in ("pst", "ost", "pab") else "pst"
    if preview.plugin == "olm":
        return "olm"
    if preview.plugin == "mail":
        if any(b.get("title") == "Mailbox" for b in preview.blocks):
            return "mbox"
        return "emlx" if path.lower().endswith(".emlx") else "eml"
    if preview.plugin == "ole" and path.lower().endswith(".msg"):
        return "msg"
    return None


class TextPane(QWidget):
    """Decoded text for text files; for binary data the ASCII column of the Hex tab, paged the same way."""

    TEXT, ASCII = 0, 1

    def __init__(self, text_limit: int, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.text_limit = text_limit
        self.text_view = viewer()
        self.ascii_view = DumpView("ascii")
        self.mode = QComboBox()
        self.mode.addItems([tr("Text"), tr("ASCII (as in Hex)")])
        self.stack = QStackedWidget()
        self.stack.addWidget(self.text_view)
        self.stack.addWidget(self.ascii_view)
        top = QHBoxLayout()
        top.addWidget(plain(tr("Show as:")))
        top.addWidget(self.mode)
        top.addWidget(self.ascii_view.controls, 1)  # rows / offset of the ASCII view, shown only with it
        top.addStretch(0)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addLayout(top)
        lay.addWidget(self.stack, 1)
        self.mode.currentIndexChanged.connect(self._mode_changed)
        self._mode_changed(self.TEXT)

    def _mode_changed(self, index: int) -> None:
        self.stack.setCurrentIndex(index)
        self.ascii_view.controls.setVisible(index == self.ASCII)

    def clear(self) -> None:
        self.text_view.clear()
        self.ascii_view.clear()

    def set_source(self, src: FileBytes) -> None:
        text = as_text(src.head(4096))
        if text is not None:
            data = src.read(0, self.text_limit)
            text = as_text(data) or ""
            if src.size > len(data):
                text += "\n" + tr("[first {n} of {total} bytes; choose ASCII to page through the whole file]").format(
                    n=f"{len(data):,}", total=f"{src.size:,}")
            self.text_view.setPlainText(text)
        self.ascii_view.set_source(src)
        index = self.TEXT if text is not None else self.ASCII
        self.mode.setCurrentIndex(index)
        self._mode_changed(index)


class FileTabs(QTabWidget):
    mail_found = Signal(str, str)  # (path, store format): a previewed file is a mailbox (T-055c)

    def __init__(self, text_limit: int = FIRST_CHUNK, parent: QWidget | None = None,
                 *, preview_first: bool = False) -> None:
        super().__init__(parent)
        self._preview_first = preview_first
        self.session: Session | None = None
        self.path: str | None = None
        self.is_file = False
        self._file_size = 0
        self.header = FileHeader(self)
        self.hex_view = DumpView("hex")
        self.text_pane = TextPane(text_limit)
        self.meta_view = viewer()
        self.preview_view = PreviewView()  # safe preview (T-044): loaded only while its tab is shown
        pages = ((self.hex_view, "Hex"), (self.text_pane, "Text"), (self.meta_view, "Metadata"),
                 (self.preview_view, "Preview"))
        for widget, title in reversed(pages) if preview_first else pages:
            self.addTab(widget, tr(title))
        self._previewed: tuple[str, str, int, int, str] | None = None
        self.currentChanged.connect(self._tab_changed)
        self.preview_view.requested.connect(self.load_preview)
        self.preview_view.browse.connect(self.load_preview)

    def clear(self) -> None:
        self.session, self.path, self.is_file = None, None, False
        self._file_size = 0
        self.header.set_path("")
        self.hex_view.clear()
        self.text_pane.clear()
        self.meta_view.clear()
        self.preview_view.clear()
        self._previewed = None

    def show_file(self, session: Session, path: str, kind: str | None = None) -> None:
        """Metadata always; hex/text for files (kind None = take it from the metadata)."""
        self.clear()
        self.session, self.path = session, path
        self.header.set_path(path)
        try:
            meta = session.metadata(path)
            self.meta_view.setPlainText(format_meta(meta))
            self.is_file = (kind or meta.get("kind")) == "file"
            if self.is_file:
                self._file_size = int(meta.get("size") or 0)
                if is_badclus(path, getattr(session, "fs_type", "")):
                    # The automatic view reads the registry, not the stream's logical contents.
                    self.setCurrentWidget(self.preview_view)
                elif not self._preview_first or self.currentWidget() in (self.hex_view, self.text_pane):
                    self._load_raw()
        except ERRORS as exc:
            self.meta_view.setPlainText(printable(str(exc)))
        self.load_preview()

    def _load_raw(self) -> None:
        session, path = self.session, self.path
        if session is None or path is None or self.hex_view.src is not None or not self.is_file:
            return
        src = FileBytes(lambda off, n: session.preview(path, off, n), self._file_size)
        self.hex_view.set_source(src)
        self.text_pane.set_source(src)

    def _tab_changed(self, _index: int) -> None:
        if self.currentWidget() in (self.hex_view, self.text_pane):
            try:
                self._load_raw()
            except ERRORS as exc:
                self.hex_view.clear(printable(str(exc)))
                self.text_pane.clear()
                self.text_pane.text_view.setPlainText(printable(str(exc)))
        self.load_preview()

    def load_preview(self, plugin: str = "auto", page: int = 0, offset: int = 0, query: str = "") -> None:
        """Decode the file in the sandboxed worker (one worker per request), only while Preview is shown."""
        path = self.path
        if self.currentWidget() is not self.preview_view or self.session is None or path is None:
            return
        if not self.is_file or self._previewed == (path, plugin, page, offset, query):
            return
        self._previewed = (path, plugin, page, offset, query)
        from PySide6.QtWidgets import QApplication

        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            result = self.session.safe_preview(path, plugin, page, offset, query)
            if plugin == "auto" and is_badclus(path, getattr(self.session, "fs_type", "")):
                for block in result.blocks:
                    if block["type"] == "properties" and block.get("title") == "NTFS bad-cluster registry":
                        block["title"] = tr("NTFS bad-cluster registry")
                        block["items"] = [[tr(key), tr(value) if key == "Status" else value]
                                          for key, value in block["items"]]
                    elif block["type"] == "text" and block.get("title") == "Scope":
                        block["title"] = tr("Scope")
                        block["text"] = tr("BADCLUS_LOGICAL_SIZE")
            self.preview_view.show_preview(result)
            self.preview_view.select_plugin(plugin)
            if fmt := mail_format(result, path):
                self.mail_found.emit(path, fmt)
        except ERRORS as exc:
            self.preview_view.clear(printable(str(exc)))
        finally:
            QApplication.restoreOverrideCursor()
