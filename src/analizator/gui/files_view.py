# FILE: src/analizator/gui/files_view.py
"""Directory tree with hex / text / metadata preview of one opened image (T-020c, T-040b).

Evidence-derived text is always PLAIN text: QTreeWidgetItem and QPlainTextEdit.setPlainText do not
interpret markup. All parsing happens in the sandboxed worker through gui/model.Session.
"""
from typing import Any

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QFontDatabase
from PySide6.QtWidgets import (
    QPlainTextEdit,
    QSplitter,
    QTabWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QWidget,
)

from analizator.commands_fs import printable
from analizator.gui.i18n import tr
from analizator.gui.model import Session, as_text, format_meta, hexdump, human_size
from analizator.gui.preview_view import PreviewView

PATH_ROLE = Qt.ItemDataRole.UserRole
KIND_ROLE = Qt.ItemDataRole.UserRole + 1
ERRORS = (OSError, ValueError, RuntimeError)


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


def viewer() -> QPlainTextEdit:
    view = QPlainTextEdit()
    view.setReadOnly(True)
    view.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
    view.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
    return view


class FilesView(QSplitter):
    failed = Signal(str)  # error text for the main window
    mail_found = Signal(str, str)  # (path, store format): a previewed file is a mailbox (T-055c)
    export_requested = Signal()  # context menu (T-064)
    hashlist_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.session: Session | None = None
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels([tr(h) for h in ("Name", "Size", "Modified", "Flags")])
        self.hex_view, self.text_view, self.meta_view = viewer(), viewer(), viewer()
        self.tabs = QTabWidget()
        for widget, title in ((self.hex_view, "Hex"), (self.text_view, "Text"), (self.meta_view, "Metadata")):
            self.tabs.addTab(widget, tr(title))
        self.preview_view = PreviewView()  # safe preview (T-044): loaded only while its tab is shown
        self.tabs.addTab(self.preview_view, tr("Preview"))
        self._previewed: tuple[str, str, int, int, str] | None = None
        self.tree.setAlternatingRowColors(True)
        self.tree.setUniformRowHeights(True)
        for col, width in enumerate((300, 90, 170)):
            self.tree.setColumnWidth(col, width)
        self.addWidget(self.tree)
        self.addWidget(self.tabs)
        self.setSizes([620, 480])
        self.tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._context_menu)
        self.tree.itemExpanded.connect(self._expand)
        self.tree.currentItemChanged.connect(self._select)
        self.tabs.currentChanged.connect(lambda _i: self._load_preview())
        self.preview_view.requested.connect(self._load_preview)
        self.preview_view.browse.connect(self._load_preview)

    def _context_menu(self, pos: Any) -> None:
        if self.session is None:
            return
        from PySide6.QtWidgets import QMenu

        menu = QMenu(self.tree)
        menu.addAction(tr("Export..."), self.export_requested.emit)
        menu.addAction(tr("Hash list..."), self.hashlist_requested.emit)
        menu.exec(self.tree.viewport().mapToGlobal(pos))

    def show_root(self, session: Session) -> None:
        self.session = session
        self.tree.clear()
        self._populate(None, "/")

    def clear(self) -> None:
        self.session = None
        self.tree.clear()
        for view in (self.hex_view, self.text_view, self.meta_view):
            view.clear()
        self.preview_view.clear()
        self._previewed = None

    def current_kind(self) -> str | None:
        item = self.tree.currentItem()
        return None if item is None else item.data(0, KIND_ROLE)

    def current_path(self) -> str | None:
        item = self.tree.currentItem()
        return None if item is None else item.data(0, PATH_ROLE)

    def reveal(self, path: str) -> bool:
        """Expands the tree down to path and selects it (which shows its preview); False if absent."""
        parts = [p for p in path.split("/") if p]
        if self.session is None or not parts:
            return False
        items = [self.tree.topLevelItem(i) for i in range(self.tree.topLevelItemCount())]
        item: QTreeWidgetItem | None = None
        current = ""
        for depth, name in enumerate(parts):
            current += "/" + name
            item = next((it for it in items if it is not None and it.data(0, PATH_ROLE) == current), None)
            if item is None:
                return False
            if depth < len(parts) - 1:
                item.setExpanded(True)  # itemExpanded -> _expand loads the children
                items = [item.child(i) for i in range(item.childCount())]
        assert item is not None
        self.tree.setCurrentItem(item)
        self.tree.scrollToItem(item)
        return True

    def _populate(self, parent: QTreeWidgetItem | None, path: str) -> None:
        assert self.session is not None
        for row in self.session.children(path):
            item = QTreeWidgetItem([row.name, human_size(row.size), row.mtime, row.flags])
            item.setData(0, PATH_ROLE, row.path)
            item.setData(0, KIND_ROLE, row.kind)
            if row.is_dir and "deleted" not in row.flags:
                item.addChild(QTreeWidgetItem(["..."]))
            if parent is None:
                self.tree.addTopLevelItem(item)
            else:
                parent.addChild(item)

    def _expand(self, item: QTreeWidgetItem) -> None:
        first = item.child(0) if item.childCount() == 1 else None
        if first is None or first.data(0, PATH_ROLE) is not None:
            return
        item.takeChildren()
        try:
            self._populate(item, item.data(0, PATH_ROLE))
        except ERRORS as exc:
            self.failed.emit(str(exc))

    def _select(self, current: QTreeWidgetItem | None, _previous: QTreeWidgetItem | None = None) -> None:
        for view in (self.hex_view, self.text_view, self.meta_view):
            view.clear()
        self.preview_view.clear()
        self._previewed = None
        if current is None or self.session is None or current.data(0, PATH_ROLE) is None:
            return
        path = current.data(0, PATH_ROLE)
        try:
            self.meta_view.setPlainText(format_meta(self.session.metadata(path)))
            if current.data(0, KIND_ROLE) == "file":
                data = self.session.preview(path)
                self.hex_view.setPlainText(hexdump(data))
                self.text_view.setPlainText(as_text(data) or "(binary data)")
        except ERRORS as exc:
            self.meta_view.setPlainText(printable(str(exc)))
        self._load_preview()

    def _load_preview(self, plugin: str = "auto", page: int = 0, offset: int = 0, query: str = "") -> None:
        """Decode the selected file in the sandboxed worker (one worker per request)."""
        item = self.tree.currentItem()
        if self.tabs.currentWidget() is not self.preview_view or item is None or self.session is None:
            return
        path = item.data(0, PATH_ROLE)
        if path is None or item.data(0, KIND_ROLE) != "file" or self._previewed == (path, plugin, page, offset, query):
            return
        self._previewed = (path, plugin, page, offset, query)
        from PySide6.QtWidgets import QApplication

        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            result = self.session.safe_preview(path, plugin, page, offset, query)
            self.preview_view.show_preview(result)
            self.preview_view.select_plugin(plugin)
            if fmt := mail_format(result, path):
                self.mail_found.emit(path, fmt)
        except ERRORS as exc:
            self.preview_view.clear(printable(str(exc)))
        finally:
            QApplication.restoreOverrideCursor()
