"""PySide6 front end (T-020c). Evidence-derived text is always shown as PLAIN text.

QLabel guesses rich text unless told otherwise, so every label and message box here sets
Qt.TextFormat.PlainText explicitly. Widgets used for evidence data (QTreeWidget items,
QTableWidgetItem, QPlainTextEdit.setPlainText) do not interpret markup.
"""
import sys

from PySide6.QtCore import Qt
from PySide6.QtGui import QAction, QFontDatabase
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QFileDialog,
    QLabel,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QToolBar,
    QTreeWidget,
    QTreeWidgetItem,
)

from analizator.commands_fs import printable
from analizator.gui.model import Session, as_text, format_meta, hexdump, human_size, load_artifacts

PATH_ROLE = Qt.ItemDataRole.UserRole
KIND_ROLE = Qt.ItemDataRole.UserRole + 1
ARTIFACT_COLUMNS = ["Severity", "Module", "Kind", "Path", "Time", "ATT&CK"]


class MainWindow(QMainWindow):
    def __init__(self, image: str | None = None, case: str | None = None, tz: str | None = None) -> None:
        super().__init__()
        self.setWindowTitle("analizator")
        self.tz = tz
        self.session: Session | None = None
        self.parts = QComboBox()
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Name", "Size", "Modified", "Flags"])
        self.hex_view, self.text_view, self.meta_view = (self._viewer() for _ in range(3))
        self.table = QTableWidget(0, len(ARTIFACT_COLUMNS))
        self.table.setHorizontalHeaderLabels(ARTIFACT_COLUMNS)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.status = QLabel("")
        self.status.setTextFormat(Qt.TextFormat.PlainText)
        tabs = QTabWidget()
        for widget, title in ((self.hex_view, "Hex"), (self.text_view, "Text"),
                              (self.meta_view, "Metadata"), (self.table, "Artifacts")):
            tabs.addTab(widget, title)
        split = QSplitter()
        split.addWidget(self.tree)
        split.addWidget(tabs)
        self.setCentralWidget(split)
        bar = QToolBar()
        self.addToolBar(bar)
        bar.addWidget(self.parts)
        for text, slot in (("Open image...", self._pick_image), ("Open case...", self._pick_case)):
            action = QAction(text, self)
            action.triggered.connect(slot)
            bar.addAction(action)
        self.statusBar().addWidget(self.status)
        self.parts.currentIndexChanged.connect(self._partition_changed)
        self.tree.itemExpanded.connect(self._expand)
        self.tree.currentItemChanged.connect(self._select)
        if image:
            self.load_image(image)
        if case:
            self.load_case(case)

    @staticmethod
    def _viewer() -> QPlainTextEdit:
        view = QPlainTextEdit()
        view.setReadOnly(True)
        view.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        view.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        return view

    def _error(self, text: str) -> None:
        box = QMessageBox(self)
        box.setIcon(QMessageBox.Icon.Warning)
        box.setWindowTitle("analizator")
        box.setTextFormat(Qt.TextFormat.PlainText)
        box.setText(printable(text))
        box.exec()

    def _pick_image(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Open image (read-only)")
        if path:
            self.load_image(path)

    def _pick_case(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Open case directory")
        if path:
            self.load_case(path)

    def load_image(self, path: str) -> None:
        if self.session:
            self.session.close()
            self.session = None
        self.tree.clear()
        self.parts.blockSignals(True)
        self.parts.clear()
        try:
            self.session = Session(path, self.tz)
        except (OSError, ValueError, RuntimeError) as exc:
            self.parts.blockSignals(False)
            self._error(str(exc))
            return
        for p in self.session.partitions:
            label = f"{p.index}: {p.type_id} {p.length >> 20} MiB {p.label or ''}"
            self.parts.addItem(printable(label.strip()), p.index)
        if not self.session.partitions:
            self.parts.addItem("whole image", None)
        self.parts.blockSignals(False)
        self._partition_changed()

    def _partition_changed(self, _index: int = 0) -> None:
        if not self.session or self.parts.count() == 0:
            return
        self.tree.clear()
        try:
            fs_type = self.session.open_partition(self.parts.currentData())
            self._populate(None, "/")
        except (OSError, ValueError, RuntimeError) as exc:
            self._error(str(exc))
            return
        self.status.setText(f"{printable(self.session.img.info().path)} | {fs_type}")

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
        except (OSError, ValueError, RuntimeError) as exc:
            self._error(str(exc))

    def _select(self, current: QTreeWidgetItem | None, _previous: QTreeWidgetItem | None = None) -> None:
        for view in (self.hex_view, self.text_view, self.meta_view):
            view.clear()
        if current is None or self.session is None or current.data(0, PATH_ROLE) is None:
            return
        path = current.data(0, PATH_ROLE)
        try:
            self.meta_view.setPlainText(format_meta(self.session.metadata(path)))
            if current.data(0, KIND_ROLE) == "file":
                data = self.session.preview(path)
                self.hex_view.setPlainText(hexdump(data))
                self.text_view.setPlainText(as_text(data) or "(binary data)")
        except (OSError, ValueError, RuntimeError) as exc:
            self.meta_view.setPlainText(printable(str(exc)))

    def load_case(self, directory: str) -> None:
        try:
            rows = load_artifacts(directory, self.tz)
        except (OSError, ValueError) as exc:
            self._error(str(exc))
            return
        self.table.setRowCount(len(rows))
        keys = ["severity", "module", "kind", "path", "time", "attack"]
        for r, row in enumerate(rows):
            for c, key in enumerate(keys):
                self.table.setItem(r, c, QTableWidgetItem(row[key]))

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt naming
        if self.session:
            self.session.close()
        super().closeEvent(event)


def run(image: str | None, case: str | None, tz: str | None) -> int:
    app = QApplication.instance() or QApplication(sys.argv[:1])
    win = MainWindow(image, case, tz)
    win.resize(1100, 700)
    win.show()
    return app.exec()
