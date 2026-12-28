"""Plain-text find, clipboard and column filtering for read-only evidence views."""
from typing import Any

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QKeySequence, QShortcut, QTextCursor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QComboBox,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QTableWidget,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from analizator.commands_fs import printable
from analizator.gui.dump_view import CHUNK, ROW, plain
from analizator.gui.filter_popup import evidence_tooltip
from analizator.gui.i18n import tr


def copy_selection(view: QAbstractItemView, full_role: int | None = None) -> None:
    rows: dict[int, list[str]] = {}
    for idx in sorted(view.selectionModel().selectedIndexes(), key=lambda i: (i.row(), i.column())):
        if isinstance(view, QTableWidget) and view.isRowHidden(idx.row()):
            continue
        full = idx.data(full_role) if full_role is not None else None
        rows.setdefault(idx.row(), []).append(str(idx.data() or "") if full is None else str(full))
    if rows:
        QApplication.clipboard().setText("\n".join("\t".join(r) for r in rows.values()))


def enable_copy(view: QAbstractItemView, full_role: int | None = None) -> None:
    shortcut = QShortcut(QKeySequence(QKeySequence.StandardKey.Copy), view)
    shortcut.setContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
    shortcut.activated.connect(lambda: copy_selection(view, full_role))


class PreviewTable(QTableWidget):
    def __init__(self, rows: int, columns: list[str]) -> None:
        super().__init__(rows, len(columns))
        self.labels = columns
        self.filters: dict[int, str] = {}
        self.setHorizontalHeaderLabels(columns)
        self.horizontalHeader().setSectionsClickable(True)
        self.horizontalHeader().sectionClicked.connect(self.choose_filter)
        self.horizontalHeader().setToolTip(tr("Click a column to filter. Clear the text to reset."))
        enable_copy(self)

    def choose_filter(self, column: int) -> None:
        value, ok = QInputDialog.getText(self, tr("Column filter"), tr("Contains"),
                                         text=self.filters.get(column, ""))
        if ok:
            self.set_filter(column, value)

    def set_filter(self, column: int, value: str) -> None:
        if value:
            self.filters[column] = value
        else:
            self.filters.pop(column, None)
        header = self.horizontalHeaderItem(column)
        if header is not None:
            header.setText(self.labels[column] + (" ▼" if value else ""))
        self.apply_filters()

    def apply_filters(self) -> None:
        self.clearSelection()
        for row in range(self.rowCount()):
            self.setRowHidden(row, any((cell := self.item(row, col)) is None or
                                       query.casefold() not in cell.text().casefold()
                                       for col, query in self.filters.items()))


class EvidenceLine(QLabel):
    """Single line with a plain, accessible full value; neither names nor paths force pane width."""

    def __init__(self, role: str = "") -> None:
        super().__init__()
        self._full_text = ""
        self.setTextFormat(Qt.TextFormat.PlainText)
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        if role:
            self.setProperty("role", role)

    def set_value(self, text: str, *, tooltip: str | None = None) -> None:
        self._full_text = printable(text)
        self.setAccessibleName(self._full_text)
        self.setToolTip(evidence_tooltip(printable(tooltip if tooltip is not None else text)) if text else "")
        self._elide()

    def _elide(self) -> None:
        self.setText(self.fontMetrics().elidedText(self._full_text, Qt.TextElideMode.ElideMiddle,
                                                  self.contentsRect().width()))

    def resizeEvent(self, event: Any) -> None:  # noqa: N802 - Qt
        super().resizeEvent(event)
        self._elide()


class FileHeader(QWidget):
    """Both the docked preview and detached windows use the same search controls."""

    def __init__(self, tabs: Any) -> None:
        super().__init__()
        self.tabs = tabs
        self.title = EvidenceLine("heading")
        self.location = EvidenceLine("muted")
        self.query = QLineEdit()
        self.query.setClearButtonEnabled(True)
        self.query.setPlaceholderText(tr("Find in preview"))
        self.mode = QComboBox()
        self.mode.addItems([tr("Current view"), tr("Whole file (UTF-8)"), tr("Whole file (hex)")])
        self.status = plain()
        self.next = QPushButton(tr("Next"))
        bar = QHBoxLayout()
        for w in (self.query, self.mode, self.next, self.status):
            bar.addWidget(w)
        box = QVBoxLayout(self)
        box.setContentsMargins(0, 0, 0, 0)
        title_bar = QHBoxLayout()
        title_bar.addWidget(self.title, 1)
        self.close_btn = QToolButton()
        self.close_btn.setText("×")
        self.close_btn.setToolTip(tr("Close file preview"))
        self.close_btn.setAccessibleName(tr("Close file preview"))
        self.close_btn.hide()
        title_bar.addWidget(self.close_btn)
        box.addLayout(title_bar)
        box.addWidget(self.location)
        box.addLayout(bar)
        self.timer = QTimer(self)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(self.read_chunk)
        self.query.returnPressed.connect(self.find_next)
        self.next.clicked.connect(self.find_next)
        self.query.textChanged.connect(self.reset)
        self.mode.currentIndexChanged.connect(self.reset)
        QShortcut(QKeySequence(QKeySequence.StandardKey.Find), self, self.focus_query)
        self.set_path("")

    def focus_query(self) -> None:
        self.query.setFocus()
        self.query.selectAll()

    def reset(self) -> None:
        self.timer.stop()
        self.offset = 0
        self.index = 0
        self.status.clear()
        self.next.setText(tr("Next"))

    def set_path(self, path: str) -> None:
        self.reset()
        self.title.set_value((path.rsplit("/", 1)[-1] or path) if path else tr("No file selected"))
        self.location.set_value(path)
        self.location.setVisible(bool(path))

    def find_next(self) -> None:
        if self.timer.isActive():
            self.reset()
            return
        text = self.query.text()
        if not text:
            return
        if self.mode.currentIndex():
            if not self.tabs.is_file:
                return
            try:
                self.needle = bytes.fromhex(text) if self.mode.currentIndex() == 2 else text.encode()
            except ValueError:
                self.status.setText(tr("Invalid hex"))
                return
            if self.needle:
                self.next.setText(tr("Stop"))
                self.read_chunk()
            return
        page = self.tabs.currentWidget()
        widgets = [page, *page.findChildren(QWidget)]
        hits: list[tuple[QPlainTextEdit | PreviewTable | QLabel, Any]] = []
        for w in widgets:
            if not w.isVisibleTo(page):
                continue
            if isinstance(w, QPlainTextEdit):
                cursor = w.document().find(text)
                while not cursor.isNull() and len(hits) < 10000:
                    hits.append((w, cursor))
                    cursor = w.document().find(text, cursor)
            elif isinstance(w, PreviewTable):
                hits.extend((w, item) for item in w.findItems(text, Qt.MatchFlag.MatchContains)
                            if not w.isRowHidden(item.row()))
            elif isinstance(w, QLabel) and w.text() and text.casefold() in w.text().casefold():
                hits.append((w, None))
        if not hits:
            self.status.setText(tr("No matches"))
            return
        i = self.index % len(hits)
        self.index = i + 1
        view, hit = hits[i]
        if isinstance(view, QPlainTextEdit):
            view.setTextCursor(hit)
            view.centerCursor()
        elif isinstance(view, PreviewTable):
            view.setCurrentItem(hit)
            view.scrollToItem(hit)
        else:
            view.setSelection(view.text().casefold().find(text.casefold()), len(text))
        for area in page.findChildren(QScrollArea):
            if area.isAncestorOf(view):
                area.ensureWidgetVisible(view)
        self.status.setText(f"{i + 1}/{len(hits)}")

    def read_chunk(self) -> None:
        dump = self.tabs.hex_view
        src = dump.src
        if src is None:
            self.reset()
            return
        try:
            data = src.read(self.offset, CHUNK)
        except (OSError, ValueError, RuntimeError) as exc:
            self.reset()
            self.status.setText(printable(str(exc)))
            return
        pos = data.find(self.needle)
        if pos >= 0:
            at = self.offset + pos
            self.offset = at + 1
            self.tabs.setCurrentWidget(dump)
            dump.bar.setValue(min(dump.bar.maximum(), at // ROW))
            cursor = dump.text.textCursor()
            cursor.movePosition(QTextCursor.MoveOperation.Start)
            line = at // ROW - dump.bar.value()
            if line:
                cursor.movePosition(QTextCursor.MoveOperation.Down, QTextCursor.MoveMode.MoveAnchor, line)
            cursor.select(QTextCursor.SelectionType.LineUnderCursor)
            dump.text.setTextCursor(cursor)
            self.status.setText(f"0x{at:x}")
            self.next.setText(tr("Next"))
        elif not data or self.offset + len(data) >= src.size or len(data) < len(self.needle):
            self.reset()
            self.status.setText(tr("No more matches"))
        else:
            self.offset += len(data) - len(self.needle) + 1
            self.status.setText(f"{100 * self.offset // src.size}%")
            self.timer.start(1)
