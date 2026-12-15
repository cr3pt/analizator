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
    QPushButton,
    QSplitter,
    QTabWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from analizator.commands_fs import printable
from analizator.gui.datefilter_bar import DateFilterBar
from analizator.gui.i18n import tr
from analizator.gui.model import Session, as_text, format_meta, hexdump, human_size
from analizator.gui.preview_view import PreviewView
from analizator.gui.tables import FilterTable
from analizator.timeutil import to_iso

PATH_ROLE = Qt.ItemDataRole.UserRole
KIND_ROLE = Qt.ItemDataRole.UserRole + 1
TIMES_ROLE = Qt.ItemDataRole.UserRole + 2
TREE_HEADERS = ("Name", "Size", "Created", "Modified", "Accessed", "Changed", "Flags")
FOUND_COLUMNS = [("path", "Path"), ("size", "Size"), ("created", "Created"), ("modified", "Modified"),
                 ("accessed", "Accessed"), ("changed", "Changed"), ("flags", "Flags")]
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

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.session: Session | None = None
        self.hidden: set[str] = set()  # known-good paths not shown (View > Hide known files)
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels([tr(h) for h in TREE_HEADERS])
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
        self.found.opener = self._reveal_found
        self.found.setVisible(False)
        left = QSplitter(Qt.Orientation.Vertical)
        left.addWidget(self.tree)
        left.addWidget(self.found)
        pane = QWidget()
        box = QVBoxLayout(pane)
        box.setContentsMargins(0, 0, 0, 0)
        box.addWidget(self.dates)
        box.addWidget(left, 1)
        self.hex_view, self.text_view, self.meta_view = viewer(), viewer(), viewer()
        self.tabs = QTabWidget()
        for widget, title in ((self.hex_view, "Hex"), (self.text_view, "Text"), (self.meta_view, "Metadata")):
            self.tabs.addTab(widget, tr(title))
        self.preview_view = PreviewView()  # safe preview (T-044): loaded only while its tab is shown
        self.tabs.addTab(self.preview_view, tr("Preview"))
        self._previewed: tuple[str, str, int, int, str] | None = None
        self.tree.setAlternatingRowColors(True)
        self.tree.setUniformRowHeights(True)
        for col, width in enumerate((300, 90, 170, 170, 170, 170)):
            self.tree.setColumnWidth(col, width)
        self.addWidget(pane)
        self.addWidget(self.tabs)
        self.setSizes([620, 480])
        self.tree.itemExpanded.connect(self._expand)
        self.tree.currentItemChanged.connect(self._select)
        self.tabs.currentChanged.connect(lambda _i: self._load_preview())
        self.preview_view.requested.connect(self._load_preview)
        self.preview_view.browse.connect(self._load_preview)

    def show_root(self, session: Session) -> None:
        self.session = session
        self.tree.clear()
        self.found.set_rows([])
        self.found.setVisible(False)
        self._listing = False
        self.dates.set_reference(*session.reference())
        self._populate(None, "/")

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
        self.tree.clear()
        self.found.set_rows([])
        self.found.setVisible(False)
        self._listing = False
        for view in (self.hex_view, self.text_view, self.meta_view):
            view.clear()
        self.preview_view.clear()
        self._previewed = None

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
        rule, tz = self.dates.rule(), self.session.tz
        for row in self.session.children(path):
            if row.path in self.hidden:
                continue
            m, a, c, b = (("" if ns is None else to_iso(ns, tz)) for ns in row.times)
            item = QTreeWidgetItem([row.name, human_size(row.size), b, m, a, c, row.flags])
            item.setData(0, PATH_ROLE, row.path)
            item.setData(0, KIND_ROLE, row.kind)
            item.setData(0, TIMES_ROLE, row.ns())
            item.setHidden(rule is not None and not row.is_dir and not rule.files(row.ns()))
            if row.is_dir and "deleted" not in row.flags:
                item.addChild(QTreeWidgetItem(["..."]))
            if parent is None:
                self.tree.addTopLevelItem(item)
            else:
                parent.addChild(item)

    # -- date filter (T-063b) -------------------------------------------------------------------
    def apply_dates(self) -> None:
        """Hide loaded files outside the rule (folders stay, their content is filtered when opened)."""
        rule = self.dates.rule()
        stack = [self.tree.topLevelItem(i) for i in range(self.tree.topLevelItemCount())]
        while stack:
            item = stack.pop()
            if item is None:
                continue
            times = item.data(0, TIMES_ROLE)
            if times is not None and item.data(0, KIND_ROLE) != "dir":
                item.setHidden(rule is not None and not rule.files(times))
            stack.extend(item.child(i) for i in range(item.childCount()))
        if rule is None:
            self._listing = False
            self.found.setVisible(False)
        elif self._listing:
            self._list_found(rule)

    def find_dates(self) -> int:
        """Every file of the volume that matches the bar, in a sortable table under the tree."""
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

    def _list_found(self, rule: Any) -> None:
        if self.session is None or self.session.fs is None:
            self.failed.emit(tr("Open a partition first."))
            return
        from PySide6.QtWidgets import QApplication

        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            rows, cut = self.session.find(rule.files)
        except ERRORS as exc:
            self.failed.emit(str(exc))
            return
        finally:
            QApplication.restoreOverrideCursor()
        self.found.set_rows([r for r in rows if r.get("path") not in self.hidden])
        self.found.setVisible(True)
        if cut:
            self.failed.emit(tr("Only the first {} matches are listed: narrow the dates.").format(len(rows)))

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
