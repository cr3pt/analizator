"""Offline case index. Opening a saved result never opens its original image."""
import json
import sqlite3
from typing import Any

from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QHBoxLayout,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
)

from analizator.case_index import PAGE, saved_volumes
from analizator.commands_fs import printable
from analizator.gui.documents_view import label
from analizator.gui.i18n import tr
from analizator.gui.tables import FilterTable
from analizator.timeutil import to_iso


class IndexView(QDialog):
    def __init__(self, win: Any) -> None:
        super().__init__(win)
        self.win = win
        self.setWindowTitle(tr("Case index"))
        self.resize(1100, 700)
        self.volumes = saved_volumes(win.case.dir)
        self.source = QComboBox()
        self.current = getattr(win.files.session, "catalog", None)
        for vol in self.volumes:
            i = vol.info
            self.source.addItem(printable(f"{i['image']}  ·  SHA-256 {i['sha256'][:16]}  ·  "
                                          f"P{i['partition']} / V{i['volume']}  ·  "
                                          f"{i['snapshot'] or ''} VSS {i['shadow']}  ·  {vol.key[:8]}"))
            if vol == self.current:
                self.source.setCurrentIndex(self.source.count() - 1)
        self.search = QLineEdit()
        self.search.setPlaceholderText(tr("Path or text (first 64 KiB of text files)"))
        self.search.returnPressed.connect(self.reset)
        self.source.currentIndexChanged.connect(self.reset)
        self.table = FilterTable([("path", "Path"), ("kind", "Type"), ("size", "Size"), ("ext", "Extension"),
                                  ("magic", "Signature"), ("modified", "Modified"), ("fragment", "Context")])
        self.table.view.selectionModel().selectionChanged.connect(self.details)
        self.info = label("")
        self.preview = QPlainTextEdit()
        self.preview.setReadOnly(True)
        box = QVBoxLayout(self)
        box.addWidget(self.source)
        bar = QHBoxLayout()
        bar.addWidget(self.search)
        self.prev, self.next = QPushButton("◀"), QPushButton("▶")
        self.prev.clicked.connect(lambda: self.load(self.offset - PAGE))
        self.next.clicked.connect(lambda: self.load(self.offset + PAGE))
        go = QPushButton(tr("Search"))
        go.clicked.connect(self.reset)
        go.setAutoDefault(False)
        rebuild = QPushButton(tr("Reindex current volume"))
        rebuild.setEnabled(bool(self.current and not win.documents.task))
        rebuild.clicked.connect(self.rebuild)
        for button in (go, self.prev, self.next, rebuild):
            button.setAutoDefault(False)
            bar.addWidget(button)
        box.addLayout(bar)
        box.addWidget(self.info)
        box.addWidget(self.table, 3)
        box.addWidget(self.preview, 1)
        self.reset()

    def rebuild(self) -> None:
        self.accept()
        self.win.documents.start(None, force=True)
        self.win.documents.show_files()

    def reset(self) -> None:
        self.query = self.search.text().strip()
        self.load(0)

    def load(self, offset: int) -> None:
        self.offset = max(0, offset)
        self.preview.clear()
        self.prev.setEnabled(self.offset > 0)
        self.next.setEnabled(False)
        self.table.set_rows([])
        if not self.volumes:
            self.info.setText(tr("No saved index. Open Interesting files to build one."))
            return
        self.vol = self.volumes[self.source.currentIndex()]
        try:
            rows = self.vol.page(self.query, self.offset)
            self.next.setEnabled(len(rows) > PAGE)
            for row in rows[:PAGE]:
                row["modified"] = to_iso(row["mtime_ns"], self.win.tz) if row["mtime_ns"] is not None else ""
                row["raw"] = row["path"]
                for key in ("path", "fragment", "ext", "magic"):
                    row[key] = printable(row[key])
            self.table.set_rows(rows[:PAGE])
            self.table.view.setColumnWidth(0, 360)
            self.info.setText(f"{tr('Saved index · filters on this page')} · "
                              f"{self.offset + 1}–{self.offset + min(PAGE, len(rows))}" if rows else tr("No matches"))
        except (sqlite3.Error, ValueError, OSError) as exc:
            self.info.setText(printable(str(exc)))

    def details(self) -> None:
        self.preview.clear()
        if row := self.table.selected():
            try:
                report = self.vol.results.get(self.vol.key, "report", row["raw"])
                visits = self.vol.results.get(self.vol.key, "history", row["raw"])
                data = [json.dumps(row, ensure_ascii=False, indent=2)]
                if report:
                    data.insert(0, report[0])
                if visits:
                    data.append(json.dumps(visits[0], ensure_ascii=False, indent=2))
                self.preview.setPlainText("\n".join(data))
            except (sqlite3.Error, ValueError, OSError) as exc:
                self.preview.setPlainText(printable(str(exc)))
