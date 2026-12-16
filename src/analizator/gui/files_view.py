# FILE: src/analizator/gui/files_view.py
"""Directory tree with hex / text / metadata / safe preview of one opened image (T-020c, T-040b, T-062).

Evidence-derived text is always PLAIN text (QTreeWidgetItem, setPlainText). All parsing happens in the
sandboxed worker through gui/model.Session. A double click on a file asks for its own preview window.
"""
import json
from typing import Any

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QInputDialog,
    QLineEdit,
    QPushButton,
    QSplitter,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from analizator.gui.datefilter_bar import DateFilterBar
from analizator.gui.file_tabs import ERRORS, FileTabs, mail_format
from analizator.gui.i18n import tr
from analizator.gui.inspect_tools import enable_copy
from analizator.gui.model import Session, human_size
from analizator.gui.preview_window import PreviewWindow
from analizator.gui.tables import FilterTable
from analizator.timeutil import to_iso

__all__ = ["ERRORS", "FilesView", "mail_format"]
PATH_ROLE = Qt.ItemDataRole.UserRole
KIND_ROLE = Qt.ItemDataRole.UserRole + 1
TIMES_ROLE = Qt.ItemDataRole.UserRole + 2
TREE_HEADERS = ("Name", "Size", "Created", "Modified", "Accessed", "Changed", "Flags")
FOUND_COLUMNS = [("path", "Path"), ("size", "Size"), ("created", "Created"), ("modified", "Modified"),
                 ("accessed", "Accessed"), ("changed", "Changed"), ("flags", "Flags")]


class FilesView(QSplitter):
    failed = Signal(str)  # error text for the main window
    mail_found = Signal(str, str)  # (path, store format): a previewed file is a mailbox (T-055c)
    export_requested = Signal()  # context menu (T-064)
    hashlist_requested = Signal()
    search_requested = Signal(str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.session: Session | None = None
        self.hidden: set[str] = set()  # known-good paths not shown (View > Hide known files)
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels([tr(h) for h in TREE_HEADERS])
        self.filters: dict[int, str] = {}
        self.tree.header().setSectionsClickable(True)
        self.tree.header().sectionClicked.connect(self.filter_column)
        self.tree.header().setToolTip(tr("Click a column to filter. Clear the text to reset."))
        enable_copy(self.tree)
        self.dates = DateFilterBar(lambda: self.session.tz if self.session else None)
        self.dates.changed.connect(self.apply_dates)
        find = QPushButton(tr("Find in whole volume"))
        find.setToolTip(tr("List every file of the volume that matches the date filter"))
        find.clicked.connect(self.find_dates)
        self.dates.buttons.insertWidget(2, find)
        self.found = FilterTable(FOUND_COLUMNS)
        self.found.sort_by = {"created": "btime_ns", "modified": "mtime_ns", "accessed": "atime_ns",
                              "changed": "ctime_ns"}
        self._listing = False  # the result table follows the filter once it has been asked for
        self._shown: set[str] | None = None  # paths kept by the date filter: matches and their folders
        self.found.opener = self._reveal_found
        self.found.setVisible(False)
        left = QSplitter(Qt.Orientation.Vertical)
        left.addWidget(self.tree)
        left.addWidget(self.found)
        self.hits = FilterTable([("path", "Path"), ("offset", "Offset"), ("encoding", "Encoding"),
                                 ("context", "Context")])
        self.hits.opener = self._reveal_found
        self.hits.hide()
        left.addWidget(self.hits)
        pane = QWidget()
        box = QVBoxLayout(pane)
        box.setContentsMargins(0, 0, 0, 0)
        self.query = QLineEdit()
        self.query.setClearButtonEnabled(True)
        self.query.setPlaceholderText(tr("Search volume"))
        self.mode = QComboBox()
        self.mode.addItems([tr("Name or path"), tr("File contents")])
        self.mode.setToolTip(tr("Content search saves hits in the case. Files over 1 GiB are skipped."))
        go = QPushButton(tr("Search"))
        go.clicked.connect(self.search)
        self.query.returnPressed.connect(self.search)
        export = QPushButton(tr("Export..."))
        export.clicked.connect(self.export_requested.emit)
        bar = QHBoxLayout()
        for widget in (self.query, self.mode, go, export):
            bar.addWidget(widget)
        box.addLayout(bar)
        box.addWidget(self.dates)
        box.addWidget(left, 1)
        self.tabs = FileTabs()
        self.hex_view, self.meta_view = self.tabs.hex_view, self.tabs.meta_view
        self.text_pane, self.text_view = self.tabs.text_pane, self.tabs.text_pane.text_view
        self.preview_view = self.tabs.preview_view
        self.windows: list[PreviewWindow] = []  # open preview windows of this session (T-062)
        self.tree.setAlternatingRowColors(True)
        self.tree.setUniformRowHeights(True)
        self.tree.setToolTip(tr("Double click a file to preview it in a new window"))
        for col, width in enumerate((300, 90, 170, 170, 170, 170)):
            self.tree.setColumnWidth(col, width)
        self.addWidget(pane)
        right = QWidget()
        preview = QVBoxLayout(right)
        preview.setContentsMargins(0, 0, 0, 0)
        preview.addWidget(self.tabs.header)
        preview.addWidget(self.tabs)
        self.addWidget(right)
        self.setSizes([620, 480])
        self.tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._context_menu)
        self.tree.itemExpanded.connect(self._expand)
        self.tree.currentItemChanged.connect(self._select)
        self.tree.itemDoubleClicked.connect(self._double_click)
        self.tabs.mail_found.connect(self.mail_found)

    @property
    def _previewed(self) -> tuple[str, str, int, int, str] | None:
        return self.tabs._previewed

    def _context_menu(self, pos: Any) -> None:
        if self.session is None:
            return
        from PySide6.QtWidgets import QApplication, QMenu

        item = self.tree.itemAt(pos)
        if item is None or item.data(0, PATH_ROLE) is None:
            return
        self.tree.setCurrentItem(item)
        menu = QMenu(self.tree)
        menu.addAction(tr("Copy path"), lambda: QApplication.clipboard().setText(item.data(0, PATH_ROLE)))
        menu.addAction(tr("Copy cell"), lambda: QApplication.clipboard().setText(item.text(self.tree.columnAt(pos.x()))))
        menu.addAction(tr("Export..."), self.export_requested.emit)
        menu.addAction(tr("Hash list..."), self.hashlist_requested.emit)
        menu.exec(self.tree.viewport().mapToGlobal(pos))

    def search(self) -> None:
        text = self.query.text()
        self.hits.hide()
        self.found.hide()
        self._listing = False
        if not text or self.session is None:
            return
        if self.mode.currentIndex():
            self.search_requested.emit(text)
            return
        needle = text.casefold()
        try:
            rows, cut = self.session.find(lambda row: needle in row["path"].casefold())
        except ERRORS as exc:
            self.failed.emit(str(exc))
            return
        self.found.set_rows([r for r in rows if r["path"] not in self.hidden])
        self.found.show()
        if cut:
            self.failed.emit(tr("Too many results. Narrow the search."))

    def show_hits(self, rows: list[dict[str, Any]]) -> None:
        from analizator.commands_fs import printable

        hits = []
        for row in rows:
            try:
                data = json.loads(row["detail"])
            except ValueError:
                continue
            if isinstance(data, dict) and row["path"] not in self.hidden:
                hits.append({"path": row["path"], "offset": data.get("offset"),
                             "encoding": printable(str(data.get("encoding", ""))),
                             "context": printable(str(data.get("context", "")))})
        self.found.hide()
        self.hits.set_rows(hits)
        self.hits.show()

    def filter_column(self, column: int) -> None:
        text, ok = QInputDialog.getText(self, tr("Column filter"), tr("Contains"),
                                        text=self.filters.get(column, ""))
        if not ok:
            return
        if text:
            self.filters[column] = text
        else:
            self.filters.pop(column, None)
        self.tree.headerItem().setText(column, tr(TREE_HEADERS[column]) + (" ▼" if text else ""))
        self.apply_dates()

    def _visible(self, item: QTreeWidgetItem) -> bool:
        directory = item.data(0, KIND_ROLE) == "dir"
        return (self._date_visible(item.data(0, PATH_ROLE), directory, item.data(0, TIMES_ROLE))
                and (directory or all(q.casefold() in item.text(i).casefold() for i, q in self.filters.items())))

    def show_root(self, session: Session) -> None:
        self.session = session
        self.hits.hide()
        self.hits.set_rows([])
        self.tabs.clear()
        self.tree.clear()
        self.found.set_rows([])
        self.found.setVisible(False)
        self._listing = False
        self._shown = None
        self.dates.set_reference(*session.reference())
        self._populate(None, "/")
        if self.dates.rule() is not None:
            self.apply_dates()

    def set_hidden(self, paths: set[str], repopulate: bool = True) -> None:
        """Rebuilds the tree from the root when the hidden set changes (expanded folders collapse)."""
        self.hidden = set(paths)
        if repopulate and self.session is not None:
            current = self.current_path()
            self.show_root(self.session)
            if current and current not in self.hidden:
                self.reveal(current)

    def clear(self) -> None:
        self.session = None
        self.hits.hide()
        self.hits.set_rows([])
        self.tree.clear()
        self.found.set_rows([])
        self.found.setVisible(False)
        self._listing = False
        self.tabs.clear()
        self.close_windows()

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
        tz = self.session.tz
        for row in self.session.children(path):
            if row.path in self.hidden:
                continue
            m, a, c, b = (("" if ns is None else to_iso(ns, tz)) for ns in row.times)
            item = QTreeWidgetItem([row.name, human_size(row.size), b, m, a, c, row.flags])
            item.setData(0, PATH_ROLE, row.path)
            item.setData(0, KIND_ROLE, row.kind)
            item.setData(0, TIMES_ROLE, row.ns())
            kind = getattr(self.session, "folder_kinds", {}).get(row.path)
            colors = {"Empty": ("#687580", "#a9b5c3"), "Folders": ("#2259ac", "#84baff"),
                      "Files": ("#007857", "#62dcb3"), "Mixed": ("#883ea0", "#dfa1ff")}
            if kind in colors:
                dark = self.tree.palette().base().color().lightness() < 128
                item.setForeground(0, QColor(colors[kind][int(dark)]))
                item.setToolTip(0, tr(kind))
            if row.is_dir and "deleted" not in row.flags:
                item.addChild(QTreeWidgetItem(["..."]))
            if parent is None:
                self.tree.addTopLevelItem(item)
            else:
                parent.addChild(item)
            item.setHidden(not self._visible(item))

    # -- date filter (T-063b) -------------------------------------------------------------------
    def _date_visible(self, path: str, is_dir: bool, times: dict[str, Any]) -> bool:
        """A file shows when it matches; a folder only when a matching file is inside it (Marcin)."""
        rule = self.dates.rule()
        if rule is None:
            return True
        if self._shown is not None:
            return path in self._shown
        return is_dir or rule.files(times)  # walk cut short: folders stay, files are checked

    def apply_dates(self) -> None:
        """One walk of the volume finds every match; the tree keeps only matches and their folders."""
        rule = self.dates.rule()
        self._shown = None
        rows: list[dict[str, Any]] = []
        if rule is not None and self.session is not None and self.session.fs is not None:
            rows = self._walk_matches(rule)
        stack = [self.tree.topLevelItem(i) for i in range(self.tree.topLevelItemCount())]
        while stack:
            item = stack.pop()
            if item is None:
                continue
            times = item.data(0, TIMES_ROLE)
            if times is not None:
                item.setHidden(not self._visible(item))
            stack.extend(item.child(i) for i in range(item.childCount()))
        if rule is None:
            self._listing = False
            self.found.setVisible(False)
        elif self._listing:
            self.found.set_rows([r for r in rows if r["path"] not in self.hidden])
            self.found.setVisible(True)

    def _walk_matches(self, rule: Any) -> list[dict[str, Any]]:
        from PySide6.QtWidgets import QApplication

        assert self.session is not None
        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            rows, cut = self.session.find(rule.files)
        except ERRORS as exc:
            self.failed.emit(str(exc))
            return []
        finally:
            QApplication.restoreOverrideCursor()
        if cut:
            self.failed.emit(tr("Only the first {} matches are listed: narrow the dates.").format(len(rows)))
            return rows
        shown: set[str] = set()
        for r in rows:
            path = str(r["path"])
            while path not in shown and path not in ("", "/"):
                shown.add(path)
                path = path.rsplit("/", 1)[0]
        self._shown = shown
        return rows

    def find_dates(self) -> int:
        """Every file of the volume that matches the bar, in a sortable table under the tree."""
        self.hits.hide()
        self._listing = True
        if not self.dates.apply():
            self.failed.emit(self.dates.error)
            return -1
        if self.dates.rule() is None:
            self.failed.emit(tr("Enter a date first."))
            return -1
        return -1 if self.found.isHidden() else self.found.model.rowCount()

    def _reveal_found(self, row: dict[str, Any], _key: str) -> None:
        if not self.reveal(str(row["path"])):
            self.failed.emit(tr("The file is not in the opened volume."))
        elif type(row.get("offset")) is int:
            self.tabs.setCurrentWidget(self.hex_view)
            self.hex_view.goto.setText(str(row["offset"]))
            self.hex_view._goto()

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

    # -- preview windows (T-062) ----------------------------------------------------------------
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
