# FILE: src/analizator/gui/files_view.py
"""Directory tree with hex / text / metadata / safe preview of one opened image (T-020c, T-040b, T-060).

Evidence-derived text is always PLAIN text (QTreeWidgetItem, setPlainText). All parsing happens in the
sandboxed worker through gui/model.Session. A double click on a file asks for its own preview window.
"""
from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QSplitter, QTreeWidget, QTreeWidgetItem, QWidget

from analizator.gui.file_tabs import ERRORS, FileTabs, mail_format
from analizator.gui.i18n import tr
from analizator.gui.model import Session, human_size
from analizator.gui.preview_window import PreviewWindow

__all__ = ["ERRORS", "FilesView", "mail_format"]
PATH_ROLE = Qt.ItemDataRole.UserRole
KIND_ROLE = Qt.ItemDataRole.UserRole + 1


class FilesView(QSplitter):
    failed = Signal(str)  # error text for the main window
    mail_found = Signal(str, str)  # (path, store format): a previewed file is a mailbox (T-055c)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.session: Session | None = None
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels([tr(h) for h in ("Name", "Size", "Modified", "Flags")])
        self.tabs = FileTabs()
        self.hex_view, self.meta_view = self.tabs.hex_view, self.tabs.meta_view
        self.text_pane, self.text_view = self.tabs.text_pane, self.tabs.text_pane.text_view
        self.preview_view = self.tabs.preview_view
        self.windows: list[PreviewWindow] = []  # open preview windows of this session (T-060)
        self.tree.setAlternatingRowColors(True)
        self.tree.setUniformRowHeights(True)
        self.tree.setToolTip(tr("Double click a file to preview it in a new window"))
        for col, width in enumerate((300, 90, 170)):
            self.tree.setColumnWidth(col, width)
        self.addWidget(self.tree)
        self.addWidget(self.tabs)
        self.setSizes([620, 480])
        self.tree.itemExpanded.connect(self._expand)
        self.tree.currentItemChanged.connect(self._select)
        self.tree.itemDoubleClicked.connect(self._double_click)
        self.tabs.mail_found.connect(self.mail_found)

    @property
    def _previewed(self) -> tuple[str, str, int, int, str] | None:
        return self.tabs._previewed

    def show_root(self, session: Session) -> None:
        self.session = session
        self.tree.clear()
        self._populate(None, "/")

    def clear(self) -> None:
        self.session = None
        self.tree.clear()
        self.tabs.clear()
        self.close_windows()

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
        self.tabs.clear()
        if current is None or self.session is None or current.data(0, PATH_ROLE) is None:
            return
        self.tabs.show_file(self.session, current.data(0, PATH_ROLE), current.data(0, KIND_ROLE))

    def _double_click(self, item: QTreeWidgetItem, _column: int) -> None:
        if item.data(0, PATH_ROLE) is not None and item.data(0, KIND_ROLE) == "file":
            self.open_window(item.data(0, PATH_ROLE))

    def open_window(self, path: str) -> PreviewWindow | None:
        """Preview a file of the opened volume in a new window; None if it is absent or not a file."""
        if self.session is None or not path:
            return None
        try:
            if self.session.metadata(path).get("kind") != "file":
                return None
        except Exception:  # noqa: BLE001 - any backend error on stat means "not in this volume"
            return None
        win = PreviewWindow(self.session, path, self)
        win.tabs.mail_found.connect(self.mail_found)
        win.destroyed.connect(lambda _obj=None: self.windows.remove(win) if win in self.windows else None)
        self.windows.append(win)
        win.show()
        win.raise_()
        win.activateWindow()
        return win

    def close_windows(self) -> None:
        for win in list(self.windows):
            win.close()
        self.windows.clear()
