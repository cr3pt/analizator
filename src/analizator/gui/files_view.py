# FILE: src/analizator/gui/files_view.py
"""Directory tree with hex / text / metadata / safe preview of one opened image (T-020c, T-040b, T-062).

Evidence-derived text is always PLAIN text (QTreeWidgetItem, setPlainText). All parsing happens in the
sandboxed worker through gui/model.Session. A double click on a file asks for its own preview window.
"""
import json
from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLineEdit,
    QPushButton,
    QSizePolicy,
    QSplitter,
    QToolButton,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from analizator.artifacts.ntfs_badclus import is_badclus
from analizator.gui import source_actions
from analizator.gui.case_panel import label
from analizator.gui.datefilter_bar import DateFilterBar
from analizator.gui.file_tabs import ERRORS, FileTabs, mail_format
from analizator.gui.filter_popup import evidence_tooltip
from analizator.gui.i18n import tr
from analizator.gui.inspect_tools import EvidenceLine, enable_copy
from analizator.gui.model import Session, human_size
from analizator.gui.preview_window import PreviewWindow
from analizator.gui.tables import FilterTable
from analizator.timeutil import to_iso

__all__ = ["ERRORS", "FilesView", "mail_format"]
PATH_ROLE = Qt.ItemDataRole.UserRole
KIND_ROLE = Qt.ItemDataRole.UserRole + 1
TIMES_ROLE = Qt.ItemDataRole.UserRole + 2
FULL_TEXT_ROLE = Qt.ItemDataRole.UserRole + 3
ARCHIVE_SOURCE_ROLE = Qt.ItemDataRole.UserRole + 4
FILE_IDENTITY_ROLE = Qt.ItemDataRole.UserRole + 5
EXTRA_COLUMNS = (2, 4, 5, 6)
TREE_HEADERS = ("Name", "Size", "Created", "Modified", "Accessed", "Changed", "Flags")
FOUND_COLUMNS = [("path", "Path"), ("size", "Size"), ("created", "Created"), ("modified", "Modified"),
                 ("accessed", "Accessed"), ("changed", "Changed"), ("flags", "Flags")]


class FilesView(QSplitter):
    failed = Signal(str)  # error text for the main window
    mail_found = Signal(str, str)  # (path, store format): a previewed file is a mailbox (T-055c)
    export_requested = Signal()  # context menu (T-064)
    hashlist_requested = Signal()
    file_sha256_requested = Signal(str, object)
    process_tree_requested = Signal(str, str)
    creation_requested = Signal(str)
    file_history_requested = Signal(str)
    explain_files_requested = Signal(object)
    search_requested = Signal(str)
    vm_scan_requested = Signal(str)
    vm_custom_requested = Signal(str)
    archive_documents_requested = Signal(str)
    archive_pdf_requested = Signal(str)  # raw filesystem path, never a display label

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.session: Session | None = None
        self._compact_list = False
        self._scope = (0, "")
        self._expanded_sizes: list[int] | None = None
        self._expanded_results = (False, False)
        self.hidden: set[str] = set()  # known-good paths not shown (View > Hide known files)
        self.scan_busy = lambda: False
        self.analysis_ready = lambda: False
        self.pdf_archive = lambda path: path.casefold().endswith((".zip", ".tar"))
        self.tree = QTreeWidget()
        self.tree.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.tree.setObjectName("fileBrowserTree")
        self.tree.setTextElideMode(Qt.TextElideMode.ElideMiddle)
        self.tree.setHeaderLabels([tr(h) for h in TREE_HEADERS])
        self.filters: dict[int, str] = {}
        self.tree.header().setSectionsClickable(True)
        self.tree.header().sectionClicked.connect(self.filter_column)
        self.tree.header().setToolTip(tr("Click a column to filter. Clear the text to reset."))
        enable_copy(self.tree, FULL_TEXT_ROLE)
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
        box.setContentsMargins(10, 8, 8, 8)
        box.setSpacing(6)
        self.source = EvidenceLine("heading")
        self.source_scope = EvidenceLine("muted")
        self.location = EvidenceLine()
        box.addWidget(self.source)
        box.addWidget(self.source_scope)
        self.source.set_value(tr("No volume open"))
        self.source_scope.hide()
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
        self.search_bar = QWidget()
        bar = QHBoxLayout(self.search_bar)
        bar.setContentsMargins(0, 0, 0, 0)
        self.filters_button = QPushButton()
        self.filters_button.setCheckable(True)
        self.filters_button.toggled.connect(self._controls_visibility)
        for widget in (self.query, self.mode, go, self.filters_button, export):
            # Grow shorter controls to the natural height of the tallest control in this row.
            policy = widget.sizePolicy()
            policy.setVerticalPolicy(QSizePolicy.Policy.Minimum)
            widget.setSizePolicy(policy)
            bar.addWidget(widget)
        box.addWidget(self.search_bar)
        self.filter_panel = QWidget()
        filter_layout = QVBoxLayout(self.filter_panel)
        filter_layout.setContentsMargins(0, 0, 0, 0)
        filter_layout.addWidget(self.dates)
        box.addWidget(self.filter_panel)
        summary = QHBoxLayout()
        self.tree_zone = label("", "muted", wrap=False)
        self.details_toggle = QCheckBox(tr("More columns"))
        self.details_toggle.toggled.connect(self._details)
        self.compact_button = QToolButton()
        self.compact_button.setCheckable(True)
        self.compact_button.setAutoRaise(True)
        self.compact_button.toggled.connect(self.set_compact_list)
        self._compact_caption()
        self.filtered_note = label(tr("Filters active"), "muted", wrap=False)
        self.filtered_note.hide()
        summary.addWidget(self.location, 1)
        self._selection_location()
        summary.addWidget(self.filtered_note)
        summary.addWidget(self.tree_zone)
        filter_layout.addWidget(self.details_toggle)
        self.show_preview_btn = QPushButton(tr("Show file preview"))
        self.show_preview_btn.hide()
        self.show_preview_btn.clicked.connect(lambda: self._show_preview_pane(True))
        summary.addWidget(self.show_preview_btn)
        summary.addWidget(self.compact_button)
        box.addLayout(summary)
        self.ntfs_note = label("", "muted")
        self.ntfs_note.hide()
        box.addWidget(self.ntfs_note)
        box.addWidget(left, 1)
        self.tabs = FileTabs(preview_first=True)
        self._controls_visibility()
        self._compact_hint()
        self.hex_view, self.meta_view = self.tabs.hex_view, self.tabs.meta_view
        self.text_pane, self.text_view = self.tabs.text_pane, self.tabs.text_pane.text_view
        self.preview_view = self.tabs.preview_view
        self.windows: list[PreviewWindow] = []  # open preview windows of this session (T-062)
        self.tree.setAlternatingRowColors(True)
        self.tree.setUniformRowHeights(True)
        self.tree.setToolTip(tr("Double click a file to preview it in a new window"))
        header = self.tree.header()
        header.setStretchLastSection(False)
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        metrics = self.tree.fontMetrics()
        date_width = metrics.horizontalAdvance("2000-00-00 00:00:00") + 24
        size_width = max(metrics.horizontalAdvance("999.9 GiB"), metrics.horizontalAdvance(tr("Size"))) + 24
        for col in range(1, len(TREE_HEADERS)):
            self.tree.setColumnWidth(col, size_width if col == 1 else date_width)
        self._details(False)
        self.addWidget(pane)
        self.preview_pane = QWidget()
        self._preview_sizes: list[int] = []
        preview = QVBoxLayout(self.preview_pane)
        preview.setContentsMargins(8, 8, 10, 8)
        preview.setSpacing(6)
        preview.addWidget(self.tabs.header)
        preview.addWidget(self.tabs)
        self.tabs.header.close_btn.clicked.connect(lambda: self._show_preview_pane(False))
        self.tabs.header.close_btn.show()
        self.addWidget(self.preview_pane)
        self.setChildrenCollapsible(False)
        self.setStretchFactor(0, 3)
        self.setStretchFactor(1, 2)
        self.setSizes([660, 440])
        self.tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._context_menu)
        self.tree.itemExpanded.connect(self._expand)
        self.tree.currentItemChanged.connect(self._select)
        self.tree.itemDoubleClicked.connect(self._double_click)
        self.tabs.mail_found.connect(self.mail_found)

    def _show_preview_pane(self, visible: bool) -> None:
        if visible == (not self.preview_pane.isHidden()):
            return
        if not visible:
            self._preview_sizes = self.sizes()
            self.tabs.header.reset()  # Stop a whole-file search once the viewer is closed.
        self.preview_pane.setVisible(visible)
        self.show_preview_btn.setVisible(not visible)
        if visible and self._preview_sizes and all(self._preview_sizes):
            self.setSizes(self._preview_sizes)

    def _compact_caption(self) -> None:
        text = tr("Expand file panel") if self._compact_list else tr("Narrow file panel for a larger preview")
        arrow = Qt.ArrowType.RightArrow if self._compact_list else Qt.ArrowType.LeftArrow
        self.compact_button.setArrowType(arrow)
        self.compact_button.setToolTip(text)
        self.compact_button.setAccessibleName(text)

    def set_compact_list(self, compact: bool) -> None:
        if compact == self._compact_list:
            return
        if compact:
            self._show_preview_pane(True)
            self._expanded_sizes = self.sizes()
            self._expanded_results = not self.found.isHidden(), not self.hits.isHidden()
        self._compact_list = compact
        self.compact_button.setChecked(compact)
        self._compact_caption()
        self._controls_visibility()
        self._details(self.details_toggle.isChecked())
        self._compact_hint()
        if compact:
            self.found.hide()
            self.hits.hide()
            self.setStretchFactor(0, 0)
            self.setStretchFactor(1, 1)
            width = max(200, min(320, self.width() // 3))
            self.setSizes([width, max(width, self.width() - width)])
        else:
            self.found.setVisible(self._expanded_results[0] and bool(self.found.all_rows))
            self.hits.setVisible(self._expanded_results[1] and bool(self.hits.all_rows))
            self.setStretchFactor(0, 3)
            self.setStretchFactor(1, 2)
            if self._expanded_sizes and all(self._expanded_sizes):
                self.setSizes(self._expanded_sizes)

    def _controls_visibility(self) -> None:
        self.search_bar.setVisible(not self._compact_list)
        visible = not self._compact_list and self.filters_button.isChecked()
        self.filter_panel.setVisible(visible)
        self.dates.setVisible(visible)
        self.tree_zone.setVisible(not self._compact_list)

    def _compact_hint(self) -> None:
        active = bool(self.filters) or self.dates.rule() is not None
        self.filters_button.setText(tr("Filters • active" if active else "Filters"))
        self.filtered_note.setVisible(self._compact_list and active)
        self.ntfs_note.setVisible(not self._compact_list and self._badclus(self.current_path() or ""))

    def _selection_location(self, path: str = "", *, directory: bool = False) -> None:
        folder = path if directory else path.rpartition("/")[0]
        self.location.set_value(tr("Folder: {}").format(folder or "/"))

    def _volume_context(self, session: Session | None) -> None:
        image = getattr(session, "image_path", "")
        name = (Path(image).name or image) if image else tr("No volume open")
        self.source.set_value(name, tooltip=image or None)
        if session is None:
            self.source_scope.set_value("")
            self.source_scope.hide()
            return
        partition = getattr(session, "partition_index", None)
        volume, snapshot = self._scope
        is_partition = partition not in (0, None) or bool(getattr(session, "partitions", ()))
        parts = [tr("Partition {}").format(partition) if is_partition else tr("Whole image")]
        if fs := getattr(session, "fs_type", ""):
            parts.append(fs.upper())
            if fs.casefold() == "apfs":
                parts.append(tr("Volume {}").format(volume))
        parts.append(snapshot or tr("Current volume"))
        self.source_scope.set_value(" · ".join(parts))
        self.source_scope.show()

    def _details(self, expanded: bool) -> None:
        for column in range(1, self.tree.columnCount()):
            # In the standard view do not hide an active filter; in names-only show a filter badge.
            self.tree.setColumnHidden(column, self._compact_list or
                                      (column in EXTRA_COLUMNS and not expanded and column not in self.filters))

    @staticmethod
    def _tree_cell(item: QTreeWidgetItem, column: int) -> str:
        value = item.data(column, FULL_TEXT_ROLE)
        return value if isinstance(value, str) else item.text(column)

    def _badclus(self, path: str) -> bool:
        return bool(self.session and is_badclus(path, getattr(self.session, "fs_type", "")))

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
        from PySide6.QtCore import QItemSelectionModel

        if not item.isSelected():
            self.tree.setCurrentItem(item, 0, QItemSelectionModel.SelectionFlag.ClearAndSelect)
        menu = QMenu(self.tree)
        path, session, fs = item.data(0, PATH_ROLE), self.session, self.session.fs
        menu.addAction(tr("Copy path"), lambda: QApplication.clipboard().setText(path))
        column = self.tree.columnAt(pos.x())
        if column >= 0:
            menu.addAction(tr("Copy cell"), lambda: QApplication.clipboard().setText(self._tree_cell(item, column)))
        ordinary = bool(item.data(0, ARCHIVE_SOURCE_ROLE) and fs is not None)
        identity = item.data(0, FILE_IDENTITY_ROLE)

        def guarded(action):
            def run():
                if session is self.session and fs is not None and fs is session.fs:
                    action()
            return run

        def current(signal):
            self.tree.setCurrentItem(item)
            signal.emit()

        ready = self.analysis_ready()
        if ordinary:
            for title, relation in source_actions.PROCESS_ACTIONS:
                source_actions.add(menu, title, guarded(lambda mode=relation: self.process_tree_requested.emit(path, mode)))
            source_actions.timeline_menu(menu.addMenu(tr("Timeline")),
                lambda mode: guarded(lambda: self.process_tree_requested.emit(path, "timeline:" + mode))(), timed=False)
            source_actions.add(menu, "Go to file creation on the timeline",
                               guarded(lambda: self.creation_requested.emit(path)))
        source_actions.file_actions(menu, path, ordinary=ordinary, ready=fs is not None, busy=self.scan_busy(),
                                    pdf_archive=self.pdf_archive(path), reason="Open the volume with the selected file.",
                                    export=guarded(lambda: current(self.export_requested)),
                                    hashes=guarded(lambda: current(self.hashlist_requested)),
                                    sha256=guarded(lambda: self.file_sha256_requested.emit(path, tuple(identity)))
                                    if identity is not None else None,
                                    pdf=guarded(lambda: self.archive_pdf_requested.emit(path)),
                                    documents=guarded(lambda: self.archive_documents_requested.emit(path)),
                                    vm=guarded(lambda: self.vm_scan_requested.emit(path)))
        if ordinary:
            source_actions.add(menu, "File scan history…", guarded(lambda: self.file_history_requested.emit(path)))
        selected = self.tree.selectedItems()
        records = [self._llm_record(entry) for entry in selected] if len(selected) <= 64 else []
        if ordinary:
            source_actions.add(menu, "Run Custom rule in VM…",
                               guarded(lambda: self.vm_custom_requested.emit(path)) if len(selected) == 1 else None,
                               ready=ready, reason="Select one allocated file." if ready
                               else "Available after a successful full scan.")
            menu.addSeparator()
            source_actions.add(menu, "Explain where these files came from and what they do"
                               if len(selected) > 1 else "Explain where this file came from and what it does",
                               guarded(lambda: self.explain_files_requested.emit(records))
                               if records and all(records) else None, ready=ready,
                               reason="Available after a successful full scan." if not ready
                               else "Select up to 64 available files.")
        try:
            menu.exec(self.tree.viewport().mapToGlobal(pos))
        finally:
            menu.deleteLater()

    @staticmethod
    def _llm_record(item: QTreeWidgetItem) -> dict[str, Any] | None:
        identity = item.data(0, FILE_IDENTITY_ROLE)
        if identity is None or not item.data(0, ARCHIVE_SOURCE_ROLE):
            return None
        inode, size = identity
        times = {key: value for key, value in (item.data(0, TIMES_ROLE) or {}).items() if type(value) is int}
        return {"path": item.data(0, PATH_ROLE),
                "metadata": {"kind": "file", "allocated": True, "size": size, "inode": inode, **times}}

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
        try:
            rows, cut = self.session.find_path(text)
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
        if self._compact_list:
            self._expanded_results = (False, True)
        else:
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
        self._details(self.details_toggle.isChecked())
        self.apply_dates()

    def _visible(self, item: QTreeWidgetItem) -> bool:
        directory = item.data(0, KIND_ROLE) == "dir"
        return (self._date_visible(item.data(0, PATH_ROLE), directory, item.data(0, TIMES_ROLE))
                and (directory or all(q.casefold() in self._tree_cell(item, i).casefold() for i, q in self.filters.items())))

    def show_root(self, session: Session, *, volume: int = 0, snapshot: str = "") -> None:
        self.session = session
        self._scope = (volume, snapshot)
        self._volume_context(session)
        self._selection_location()
        self.tree_zone.setText(session.tz or "UTC")
        self.ntfs_note.hide()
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
        self._compact_hint()

    def set_hidden(self, paths: set[str], repopulate: bool = True) -> None:
        """Rebuilds the tree from the root when the hidden set changes (expanded folders collapse)."""
        self.hidden = set(paths)
        if repopulate and self.session is not None:
            current = self.current_path()
            volume, snapshot = self._scope
            self.show_root(self.session, volume=volume, snapshot=snapshot)
            if current and current not in self.hidden:
                self.reveal(current)

    def clear(self) -> None:
        self.session = None
        self._scope = (0, "")
        self._volume_context(None)
        self._selection_location()
        self.tree_zone.clear()
        self.ntfs_note.hide()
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
        self._show_preview_pane(True)
        self.tree.scrollToItem(item)
        return True

    def _populate(self, parent: QTreeWidgetItem | None, path: str) -> None:
        assert self.session is not None
        tz = self.session.tz
        for row in self.session.children(path):
            if row.path in self.hidden:
                continue
            m, a, c, b = (("" if ns is None else to_iso(ns, tz)) for ns in row.times)
            dates = (b, m, a, c)
            item = QTreeWidgetItem([row.name, human_size(row.size),
                                    *(value.split(".", 1)[0].replace("T", " ") for value in dates), row.flags])
            for col, value in enumerate(dates, 2):
                if value:
                    item.setData(col, FULL_TEXT_ROLE, value)
                    item.setToolTip(col, value)
            item.setTextAlignment(1, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            if self._badclus(row.path):
                item.setToolTip(1, tr("Logical stream size, not the size of bad clusters"))
            item.setToolTip(0, evidence_tooltip(row.path))
            item.setData(0, PATH_ROLE, row.path)
            item.setData(0, KIND_ROLE, row.kind)
            ordinary = row.kind == "file" and "deleted" not in row.flags.split(", ")
            item.setData(0, ARCHIVE_SOURCE_ROLE, ordinary)
            if ordinary:
                item.setData(0, FILE_IDENTITY_ROLE, (row.inode, row.size))
            item.setData(0, TIMES_ROLE, row.ns())
            kind = getattr(self.session, "folder_kinds", {}).get(row.path)
            colors = {"Empty": ("#687580", "#a9b5c3"), "Folders": ("#2259ac", "#84baff"),
                      "Files": ("#007857", "#62dcb3"), "Mixed": ("#883ea0", "#dfa1ff")}
            if kind in colors:
                dark = self.tree.palette().base().color().lightness() < 128
                item.setForeground(0, QColor(colors[kind][int(dark)]))
                item.setToolTip(0, evidence_tooltip(row.path + "\n" + tr(kind)))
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
            if not self._compact_list:
                self.found.setVisible(True)
        self._compact_hint()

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
        self.ntfs_note.hide()
        if current is None or self.session is None or (path := current.data(0, PATH_ROLE)) is None:
            self._selection_location()
            return
        self._show_preview_pane(True)
        self._selection_location(path, directory=current.data(0, KIND_ROLE) == "dir")
        if self._badclus(path):
            self.ntfs_note.setText(tr("BADCLUS_LOGICAL_SIZE"))
            self.ntfs_note.setVisible(not self._compact_list)
        self.tabs.show_file(self.session, path, current.data(0, KIND_ROLE))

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
