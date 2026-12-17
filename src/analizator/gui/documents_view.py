"""Volume-specific file inventory and case-wide detector evidence."""
from threading import Event
from typing import Any

from PySide6.QtCore import QObject, QRunnable, Qt, QThreadPool, Signal
from PySide6.QtWidgets import (
    QDialog,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTabBar,
    QVBoxLayout,
    QWidget,
)

from analizator.case_index import Volume
from analizator.commands_fs import printable
from analizator.contracts.types import Artifact, FileEntry
from analizator.documents import CATEGORIES, analyze, categories, detections
from analizator.gui.i18n import tr
from analizator.gui.jobs import Target
from analizator.gui.model import MAX_FOUND, Session, file_record
from analizator.gui.tables import FilterTable
from analizator.timeutil import to_iso

Row = dict[str, Any]


def inventory(fs: Any, tz: str | None, stop: Event) -> tuple[list[Row], list[str]]:
    rows: list[Row] = []
    skipped = False

    def add(entry: FileEntry) -> None:
        nonlocal skipped
        if stop.is_set():
            raise InterruptedError
        if entry.kind != "file" or not entry.allocated:
            return
        if groups := categories(entry.path):
            if len(rows) >= MAX_FOUND:
                skipped = True
                return
            rows.append({**file_record(entry, tz), "raw": entry.path, "groups": groups,
                         "name": printable(entry.path.rsplit("/", 1)[-1]), "status": ""})

    errors = fs.walk("/", True, add)
    if skipped:
        errors.append(tr("File list truncated"))
    return rows, errors


def history_rows(fs: Any, path: str, tz: str | None, stop: Event) -> tuple[list[Row], list[str]]:
    rows: list[Row] = []

    def add(art: Artifact) -> None:
        if stop.is_set():
            raise InterruptedError
        data = art.data
        urls = data.get("urls")
        url = data.get("url") or (" → ".join(str(u) for u in urls if u) if isinstance(urls, list) else "")
        rows.append({"time": to_iso(art.timestamp_ns, tz) if art.timestamp_ns is not None else "",
                     "ts_ns": art.timestamp_ns, "url": printable(str(url)[:8192]),
                     "title": printable(str(data.get("title") or data.get("target_path") or "")),
                     "browser": printable(str(data.get("browser", ""))), "kind": printable(art.kind),
                     "profile": printable(str(data.get("profile") or "")),
                     "user": printable(str(data.get("user") or ""))})

    errors = fs.history(path, add)
    return rows, errors


class Result(QObject):
    ready = Signal(object, object, str)


class Work(QRunnable):
    """Own session so browsing and changing the partition never race the image reader."""

    def __init__(self, target: Target, tz: str | None, row: Row | None, history: bool,
                 volume: Volume | None = None, force: bool = False) -> None:
        super().__init__()
        self.target, self.tz, self.row = target, tz, row
        self.volume, self.force = volume, force
        self.history = history
        self.stop = Event()
        self.result = Result()

    def load(self) -> Any:
        t, vol = self.target, self.volume
        if self.row is None and vol and vol.ready() and not self.force:
            return inventory(vol, self.tz, self.stop)
        session = Session(t.image, self.tz, t.unlock.pair() if t.unlock else None,
                          t.unlock.key_id if t.unlock else None)
        try:
            session.open_partition(t.partition, t.volume, ("vss", t.shadow) if t.shadow is not None else t.snapshot)
            if self.row is None:
                if vol:
                    vol.build(session, self.stop.is_set, self.force)
                return inventory(vol or session.fs, self.tz, self.stop)
            path = self.row["raw"]
            if vol:
                vol.check(session.img)
                if self.history and (cached := vol.results.get(vol.key, "history", path)):
                    for item in cached[0]:
                        if item["ts_ns"] is not None:
                            item["time"] = to_iso(item["ts_ns"], self.tz)
                    return cached
            result = (history_rows(session.fs, path, self.tz, self.stop) if self.history else
                      analyze(session.fs, path, self.row["size"], self.stop.is_set))
            if vol and not self.stop.is_set():
                vol.check(session.img)
                if not self.history or not result[1]:
                    vol.results.put(vol.key, "history" if self.history else "report", path, result)
            return result
        finally:
            session.close()

    def run(self) -> None:
        error, result = "", None
        try:
            result = self.load()
            if self.row is None and self.volume:
                reports = self.volume.results.items(self.volume.key, "report")
                for row in result[0]:
                    if row["raw"] in reports:
                        row["report"], review, row["hit"] = reports[row["raw"]]
                        row["status"] = tr("Review") if review else tr("See report")
        except Exception as exc:  # noqa: BLE001 - a worker failure should not close the UI
            error = printable(str(exc)) or type(exc).__name__
        if not self.stop.is_set():
            self.result.ready.emit(self.stop, result, error)


def label(text: str) -> QLabel:
    widget = QLabel(text)
    widget.setTextFormat(Qt.TextFormat.PlainText)
    widget.setWordWrap(True)
    return widget


class Documents(QWidget):
    def __init__(self, win: Any) -> None:
        super().__init__()
        self.win = win
        self.preferred: str | None = None
        self.task: Work | None = None
        self.loaded = False
        self.local_hits: dict[str, Row] = {}
        self.bar = QTabBar()
        self.bar.setExpanding(False)
        self.bar.setUsesScrollButtons(True)
        self.table = FilterTable([("name", "Name"), ("status", "Analysis"), ("size", "Size"),
                                  ("modified", "Modified"), ("path", "Path")])
        self.table.opener = lambda row, key: self.open_row(row)
        self.visits = QPushButton(tr("Visits and downloads"))
        self.visits.clicked.connect(lambda: self.open_row(self.table.selected()))
        self.table.toolbar.addWidget(self.visits)
        self.table.sort_by["modified"] = "mtime_ns"
        self.bar.currentChanged.connect(self.filter)
        self.info = label("")
        self.report = QPlainTextEdit()
        self.report.setReadOnly(True)
        self.report.setPlaceholderText(tr("STATIC_HINT"))
        self.table.view.selectionModel().selectionChanged.connect(self.selection)
        self.table.model.modelReset.connect(self.selection)
        self.inspect = QPushButton(tr("Static analysis"))
        self.inspect.clicked.connect(self.inspect_selected)
        preview = QPushButton(tr("Preview"))
        preview.clicked.connect(lambda: self.preview(self.table.selected()))
        self.reload = QPushButton(tr("Refresh"))
        self.reload.clicked.connect(lambda: self.start(None, force=True))
        self.cancel = QPushButton(tr("Stop"))
        self.cancel.clicked.connect(self.stop)
        for button in (preview, self.inspect, self.reload, self.cancel):
            self.table.toolbar.addWidget(button)
        split = QSplitter(Qt.Orientation.Vertical)
        split.addWidget(self.table)
        detail = QWidget()
        box = QVBoxLayout(detail)
        box.setContentsMargins(0, 0, 0, 0)
        self.query = QLineEdit()
        self.query.setClearButtonEnabled(True)
        self.query.setPlaceholderText(tr("Find in analysis (Enter)"))
        self.query.returnPressed.connect(self.find_in_report)
        box.addWidget(self.query)
        box.addWidget(self.report)
        split.addWidget(detail)
        split.setStretchFactor(0, 3)
        layout = QVBoxLayout(self)
        layout.addWidget(self.bar)
        layout.addWidget(self.info)
        layout.addWidget(split)
        self.bad = FilterTable([("id", "ID"), ("module", "Source"), ("kind", "Type"),
                                ("path", "Path"), ("detail", "Detail")])
        self.bad.box.insertWidget(0, label(tr("DETECTION_HINT")))
        def show_detail(row: dict[str, Any], key: str) -> None:
            self.bad.show_text(row, "detail")

        self.bad.opener = show_detail
        locate = QPushButton(tr("Find on current volume"))
        locate.clicked.connect(self.locate)
        self.bad.toolbar.addWidget(locate)
        self.stop()

    def find_in_report(self) -> None:
        text = self.query.text()
        if text and not self.report.find(text):
            cursor = self.report.textCursor()
            cursor.setPosition(0)
            self.report.setTextCursor(cursor)
            self.report.find(text)

    def locate(self) -> None:
        row = self.bad.selected()
        if row and not self.win.show_file(row.get("raw", row["path"])):
            self.win._error(tr("No matches"))

    def restore_hits(self, volume: Volume) -> None:
        for path, (report, _, hit) in volume.results.items(volume.key, "report").items():
            if hit:
                self.local_hits[path] = dict(id="-", module="ClamAV", kind=hit, raw=path,
                                             path=printable(path), detail=report)
        self.refresh_detections()

    def refresh_detections(self) -> None:
        rows = [*self.local_hits.values(), *detections(self.win.artifacts.all_rows)]
        self.bad.set_rows(rows)
        self.win.actions_by_name["malicious"].setVisible(bool(rows))
        tabs = self.win.tabs
        pos = tabs.indexOf(self.bad)
        if rows and pos < 0:
            anchor = tabs.indexOf(self)
            tabs.insertTab(anchor + 1 if anchor >= 0 else tabs.count(), self.bad, tr("Malicious files"))
        if not rows and pos >= 0:
            tabs.removeTab(pos)

    def show_files(self) -> None:
        tabs = self.win.tabs
        if tabs.indexOf(self) < 0:
            pos = tabs.indexOf(self.bad)
            tabs.insertTab(pos if pos >= 0 else tabs.count(), self, tr("Interesting files"))
        tabs.setCurrentWidget(self)
        if not self.loaded and not self.task:
            self.start(None)

    def reset(self) -> None:
        self.stop()
        self.loaded = False
        self.preferred = None
        self.local_hits.clear()
        self.refresh_detections()
        self.table.set_rows([])
        self.table.clear_column_filters()
        self.table.filter.clear()
        self.query.clear()
        self.rebuild()
        self.info.clear()
        pos = self.win.tabs.indexOf(self)
        if pos >= 0:
            self.win.tabs.removeTab(pos)

    def stop(self) -> None:
        if self.task:
            self.task.stop.set()
            self.info.setText(tr("Stopped"))
            if self.task.row is None and self.task.volume:
                self.win.status.setText(tr("Stopped"))
        self.task = None
        self.cancel.setEnabled(False)
        self.reload.setEnabled(True)
        self.selection()

    def selection(self) -> None:
        row = self.table.selected()
        self.inspect.setEnabled(bool(row) and self.task is None)
        self.report.setPlainText(row.get("report", "") if row else "")

    def inspect_selected(self) -> None:
        if row := self.table.selected():
            self.start(row)

    def open_row(self, row: Row | None) -> None:
        if row and "Browser history" in row["groups"] and not row["raw"].lower().endswith("/index.dat"):
            self.start(row, history=True)
        else:
            self.preview(row)

    def preview(self, row: Row | None) -> None:
        if row and not self.win.files.open_window(row["raw"]):
            self.win.show_file(row["raw"])

    def start(self, row: Row | None, history: bool = False, force: bool = False) -> None:
        target = self.win.target()
        if not target or self.task:
            return
        vol = getattr(self.win.session, "catalog", None)
        self.reload.setText(tr("Reindex") if vol else tr("Refresh"))
        self.task = Work(target, self.win.tz, row, history, vol, force)
        self.task.result.ready.connect(self.done)
        self.info.setText(tr("Analyzing file…") if row else tr("Listing files…"))
        if row is None and vol:
            self.win.status.setText(tr("Indexing · stop in Interesting files"))
        self.inspect.setEnabled(False)
        self.reload.setEnabled(False)
        self.cancel.setEnabled(True)
        QThreadPool.globalInstance().start(self.task)

    def done(self, token: Event, result: Any, error: str) -> None:
        if self.task is None or token is not self.task.stop:
            return
        row, history = self.task.row, self.task.history
        if row is None and self.task.volume:
            warning = result[1][0] if not error and result[1] else ""
            self.win.status.setText(error or printable(str(warning)) or tr("Index ready"))
        self.task = None
        self.stop()
        self.info.setText(error)
        if error:
            return
        if history and row:
            rows, errors = result
            dialog = QDialog(self)
            dialog.setWindowTitle(row["path"])
            dialog.resize(1080, 620)
            table = FilterTable([("time", "Time"), ("browser", "Browser"), ("user", "User"),
                                 ("profile", "Profile"), ("kind", "Kind"), ("title", "Title / target"),
                                 ("url", "URL")])
            table.set_rows(rows)
            table.sort_column("time", descending=True)
            layout = QVBoxLayout(dialog)
            if errors or not rows:
                layout.addWidget(label(printable(str(errors[0])) if errors else tr("No matches")))
            layout.addWidget(table)
            table.view.setColumnWidth(0, 210)
            table.view.setColumnWidth(5, 210)
            dialog.exec()
            dialog.deleteLater()
        elif row is None:
            rows, errors = result
            self.loaded = True
            self.local_hits = {r["raw"]: dict(id="-", module="ClamAV", kind=r["hit"], raw=r["raw"],
                                              path=r["path"], detail=r["report"]) for r in rows if r.get("hit")}
            self.refresh_detections()
            self.table.set_rows(rows)
            self.rebuild()
            self.info.setText(printable(str(errors[0])) if errors else tr("STATIC_HINT") if rows else tr("No matches"))
        else:
            report, review, hit = result
            self.local_hits.pop(row["raw"], None)
            if hit:
                self.local_hits[row["raw"]] = dict(id="-", module="ClamAV", kind=hit, raw=row["raw"],
                                                   path=row["path"], detail=report)
            self.refresh_detections()
            row["report"] = report
            row["status"] = tr("Review") if review else tr("See report")
            self.info.setText(tr("STATIC_HINT"))
            self.rebuild()
            for i, current in enumerate(self.table.model.rows):
                if current is row:
                    self.table.view.selectRow(i)
                    break

    def rebuild(self) -> None:
        active = self.bar.tabData(self.bar.currentIndex()) if self.bar.count() else None
        if self.loaded and self.preferred:
            active, self.preferred = self.preferred, None
        self.bar.blockSignals(True)
        while self.bar.count():
            self.bar.removeTab(0)
        counts: dict[str, int] = {}
        for row in self.table.all_rows:
            for name in row["groups"]:
                counts[name] = counts.get(name, 0) + 1
            if row["status"] == tr("Review"):
                counts["Review"] = counts.get("Review", 0) + 1
        for key in (*CATEGORIES, "Review"):
            if counts.get(key):
                i = self.bar.addTab(f"{tr(key)} ({counts[key]})")
                self.bar.setTabData(i, key)
                if key == active:
                    self.bar.setCurrentIndex(i)
        self.bar.blockSignals(False)
        self.filter(self.bar.currentIndex())

    def filter(self, index: int) -> None:
        key = self.bar.tabData(index) if index >= 0 else None
        self.visits.setVisible(key == "Browser history")
        self.table.predicate = (lambda r: r["status"] == tr("Review")) if key == "Review" else (
            lambda r: key in r["groups"])
        self.table.apply()
