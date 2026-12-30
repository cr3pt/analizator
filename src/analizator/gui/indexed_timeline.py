"""Paged case timeline. SQLite snapshots and chart aggregation run off the Qt thread."""
import json
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from math import log1p

from PySide6.QtCore import QTimer, Qt
from PySide6.QtWidgets import (QAbstractItemView, QComboBox, QHBoxLayout, QInputDialog, QLabel, QLineEdit, QMenu,
                               QPlainTextEdit, QPushButton, QSplitter, QTreeWidget, QTreeWidgetItem,
                               QVBoxLayout, QWidget)

from analizator import timeline_index as idx
from analizator.case_reader import case_snapshot
from analizator.gui.event_details import Indicators, preview, tooltip
from analizator.gui.i18n import tr
from analizator.gui.source_actions import timeline_menu
from analizator.timeutil import to_iso

_POOL = ThreadPoolExecutor(max_workers=2, thread_name_prefix="case-timeline")
MODES = {"before": "Show preceding chain", "after": "Show subsequent events",
         "file": "File history", "process": "Process history", "user": "User and session",
         "network": "Network activity", "url": "Browser URL", "writer": "File writer", "download": "Downloads",
         "warnings": "Time anomalies", "marks": "Bookmarks", "search": "Search", "": "All events"}


def available(directory):
    with case_snapshot(directory) as db:
        return idx.sources(db)


def read_page(directory, query, chart):
    with case_snapshot(directory) as db:
        rows, more = idx.page(db, query)
        for row in rows:
            if row["aid"] and (row["module"] == "windows.evtx" or row["kind"] in
                               ("scheduled_task", "browser_download", "browser_visit")):
                raw = db.execute("SELECT data FROM artifacts WHERE id=?", (row["aid"],)).fetchone()
                data = json.loads(raw[0])
                fields = data.get("fields")
                fallback = row["label"]
                code = data.get("event_id")
                channel = str(data.get("channel")).lower()
                if ((channel == "security" and code == 4698) or
                        (channel == "microsoft-windows-taskscheduler/operational" and code == 106)):
                    fallback = tr("Scheduled task created")
                task = data if row["kind"] == "scheduled_task" else None
                if task is not None:
                    fallback = tr("Scheduled task definition")
                    if not task.get("uri"):
                        task = {**task, "uri": row["path"]}
                row["summary"], row["ioc"] = preview(fields if isinstance(fields, dict) else data,
                                                     fallback, task)
        bins = idx.histogram(db, query) if chart else None
        missing = db.execute("SELECT count(*) FROM tl_events WHERE sid=? AND ns IS NULL", (query.sid,)).fetchone()[0]
        undated = db.execute("""SELECT count(*) FROM tl_files f WHERE sid=? AND NOT EXISTS
            (SELECT 1 FROM tl_events e WHERE e.fid=f.fid)""", (query.sid,)).fetchone()[0] if chart else None
        marks = list(db.execute("SELECT lo,hi,event,body FROM tl_marks WHERE sid=? ORDER BY created_ns DESC",
                                (query.sid,)))
        failures = db.execute("""SELECT count(*) FROM file_history_routes WHERE run_id=(
            SELECT run_id FROM file_history_runs WHERE source_id=(SELECT source FROM tl_sources WHERE sid=?)
            ORDER BY started_ns DESC LIMIT 1) AND state='failed'""", (query.sid,)).fetchone()[0] if chart else None
        return rows, more, bins, missing, undated, marks, failures


def button(layout, title, action):
    widget = QPushButton(tr(title))
    widget.clicked.connect(lambda: action())
    layout.addWidget(widget)
    return widget


class IndexedTimeline(QWidget):
    def __init__(self, win):
        super().__init__()
        self.win = win
        self.directory = self.job = self.query = None
        self.history = []
        self.rows = []
        self.bins = []
        self.pending = None
        self.focus_id = None
        self.undated = self.failures = 0
        layout = QVBoxLayout(self)
        top = QHBoxLayout()
        layout.addLayout(top)
        self.source = QComboBox()
        self.source.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.source.activated.connect(lambda _: self.reset())
        top.addWidget(self.source, 1)
        self.search = QLineEdit()
        self.search.setPlaceholderText(tr("Path, process, user, IP or URL"))
        self.search.returnPressed.connect(self.find)
        top.addWidget(self.search, 1)
        button(top, "Search", self.find)
        button(top, "Time anomalies", lambda: self.filter("warnings"))
        button(top, "All events", self.reset)
        self.status = QLabel()
        self.status.setTextFormat(Qt.TextFormat.PlainText)
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        self.chart = QHBoxLayout()
        self.chart.setSpacing(2)
        layout.addLayout(self.chart)
        zoom = QHBoxLayout()
        layout.addLayout(zoom)
        button(zoom, "Zoom in", lambda: self.zoom(0.5))
        button(zoom, "Zoom out", lambda: self.zoom(2))
        button(zoom, "Bookmark event", lambda: self.bookmark(False))
        button(zoom, "Bookmark range", lambda: self.bookmark(True))
        self.marks = QComboBox()
        self.marks.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.marks.activated.connect(self.restore)
        zoom.addWidget(self.marks, 1)
        split = QSplitter(Qt.Orientation.Vertical)
        self.table = QTreeWidget()
        self.table.setRootIsDecorated(False)
        self.table.setHeaderLabels([tr(k) for k in ("Time", "Source", "Event", "Path", "Time anomalies")])
        for i, width in enumerate((255, 135, 250, 380)):
            self.table.setColumnWidth(i, width)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self.menu)
        self.table.currentItemChanged.connect(self.details)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.info = QPlainTextEdit()
        self.info.setReadOnly(True)
        split.addWidget(self.table)
        split.addWidget(self.info)
        split.setSizes([480, 160])
        layout.addWidget(split)
        self.indicators = Indicators()
        layout.addLayout(self.indicators)
        self.table.currentItemChanged.connect(lambda item, _: self.indicators.show_values({}) if not item else None)
        actions = QHBoxLayout()
        layout.addLayout(actions)
        self.prev = button(actions, "Previous page", self.back)
        self.next = button(actions, "Next page", self.forward)
        self.mode = QComboBox()
        for key in ("file", "writer", "process", "user", "network", "url", "download"):
            self.mode.addItem(tr(MODES[key]), key)
        actions.addWidget(self.mode)
        button(actions, "Correlate", lambda: self.filter(self.mode.currentData()))
        button(actions, "Refresh", lambda: self.refresh(self.win.case))
        self.poll = QTimer(self)
        self.poll.timeout.connect(self.check)
        self.live = QTimer(self)
        self.live.setInterval(5000)
        self.live.timeout.connect(self.update_live)
        self.setEnabled(False)

    def showEvent(self, event):
        super().showEvent(event)
        self.live.start()
        self.refresh(self.win.case)

    def hideEvent(self, event):
        self.live.stop()
        super().hideEvent(event)

    def update_live(self):
        if self.win.scanning and not self.job:
            self.refresh(self.win.case)

    def refresh(self, case):
        directory = case.dir if case else None
        if directory != self.directory or directory is None:
            self.directory = directory
            self.query = self.pending = self.focus_id = None
            self.source.clear()
            self.marks.clear()
            self.search.clear()
            self.table.clear()
            self.info.clear()
            self.rows = []
            self.history.clear()
            self.draw([])
            self.status.clear()
        if not directory:
            self.setEnabled(False)
            return False
        try:
            scopes = available(directory)
        except (sqlite3.Error, OSError, ValueError) as exc:
            self.status.setText(str(exc))
            return False
        self.setEnabled(bool(scopes))
        self.source.clear()
        for item in scopes:
            origin = json.loads(item["origin"])
            caption = (f"#{origin.get('evidence_id')} · P{origin.get('partition')} · V{origin.get('volume')} · "
                       f"{origin.get('snapshot') or ''} · VSS {origin.get('shadow')} · {item['source'][:12]} · "
                       f"{item['status']}")
            self.source.addItem(caption, item["sid"])
        if not scopes:
            self.query = None
            self.table.clear()
            self.info.clear()
            self.rows = []
            self.draw([])
            self.status.setText(tr("No indexed events. Start a disk scan or use the case archive."))
            return False
        index = self.source.findData(self.query.sid) if self.query else -1
        self.source.setCurrentIndex(max(0, index))
        if index < 0:
            self.query = idx.Query(self.source.currentData())
            self.history.clear()
        if self.isVisible():
            self.load()
        return True

    def locate(self, aid):
        if not self.directory or not self.source.count():
            return False
        try:
            with case_snapshot(self.directory) as db:
                event = db.execute("SELECT sid,ns,eid FROM tl_events WHERE aid=? AND ns IS NOT NULL", (aid,)).fetchone()
            if event:
                sid, ns, eid = event
                self.go(idx.Query(sid, cursor=(ns, eid-1)), eid)
                self.win.tabs.setCurrentWidget(self)
                return True
        except (sqlite3.Error, ValueError, OSError) as exc:
            self.status.setText(str(exc))
        return False

    def menu(self, pos):
        item = self.table.itemAt(pos)
        if item is None:
            return
        self.table.setCurrentItem(item)
        row = self.selected()
        menu = QMenu(self.table)
        timeline_menu(menu, lambda mode: self.navigate(row, mode))
        menu.exec(self.table.viewport().mapToGlobal(pos))
        menu.deleteLater()

    def from_path(self, origin, path, mode):
        if self.refresh(self.win.case):
            with case_snapshot(self.directory) as db:
                scopes = [s["sid"] for s in idx.sources(db) if json.loads(s["origin"]) == origin]
            if len(scopes) == 1:
                return self.navigate(dict(sid=scopes[0], path=path, eid=0, aid=None), mode)
        self.win._error(tr("No unique timeline source. Check the image and scan scope."))

    def from_artifact(self, aid, mode):
        if self.refresh(self.win.case):
            with case_snapshot(self.directory) as db:
                row = db.execute("""SELECT e.sid,e.ns,e.eid,e.aid,
                    coalesce((SELECT value FROM tl_links WHERE eid=e.eid AND kind='display'),a.source_path) AS path
                    FROM tl_events e JOIN artifacts a ON a.id=e.aid WHERE e.aid=?""", (aid,)).fetchone()
            if row:
                return self.navigate(dict(row), mode)
        self.win._error(tr("No indexed event for this artifact."))

    def navigate(self, row, mode):
        sid = row["sid"]
        anchor = row["eid"] if row["aid"] else 0
        query = idx.Query(sid)
        focus = -1
        if mode.startswith("range:") or mode in ("before", "after"):
            ns = row["ns"]
            if ns is None:
                return self.win._error(tr("Missing event time."))
            if mode.startswith("range:"):
                seconds = int(mode.split(":")[1])
                if not seconds:
                    seconds, ok = QInputDialog.getInt(self, tr("Custom range…"), tr("Seconds on each side"), 5, 1)
                    if not ok:
                        return
                span = seconds * 10**9
                query = idx.Query(sid, max(idx.MIN, ns-span), min(idx.MAX, ns+span))
                focus = row["eid"]
            elif mode == "before":
                query = idx.Query(sid, hi=ns-1, reverse=True)
            else:
                query = idx.Query(sid, lo=ns+1)
        if not mode.startswith("range:"):
            if mode in ("first", "last"):
                query = replace(query, reverse=mode == "last")
                mode = "file"
            query = replace(query, mode=mode, value=row["path"] or "", anchor=anchor)
        self.search.clear()
        self.go(query, focus)
        self.win.tabs.setCurrentWidget(self)

    def reset(self):
        self.search.clear()
        if self.source.currentData() is not None:
            self.go(idx.Query(self.source.currentData()))

    def go(self, query, focus=None):
        self.history.clear()
        self.focus_id = focus
        self.query = query
        self.table.clear()
        self.rows = []
        self.info.clear()
        self.draw([])
        self.next.setEnabled(False)
        self.prev.setEnabled(False)
        self.source.setCurrentIndex(self.source.findData(query.sid))
        self.load()

    def find(self):
        if self.query:
            self.go(idx.Query(self.query.sid, mode="search", value=self.search.text().strip()))

    def filter(self, mode):
        row = self.selected()
        if mode == "warnings" and self.query:
            self.go(idx.Query(self.query.sid, mode=mode))
        elif row:
            self.go(idx.Query(row["sid"], mode=mode, value=row["path"], anchor=row["eid"]))

    def load(self, chart=True):
        if not self.query:
            return
        self.status.setText(tr("Reading timeline index…"))
        self.pending = (self.directory, self.query, chart or bool(self.job))
        if self.job is None:
            self.launch()

    def launch(self):
        self.request, self.pending = self.pending, None
        self.job = _POOL.submit(read_page, *self.request)
        self.poll.start(75)

    def check(self):
        if not self.job.done():
            return
        job, self.job = self.job, None
        self.poll.stop()
        if self.pending:
            self.launch()
            return
        if self.request[:2] != (self.directory, self.query):
            return
        try:
            self.render(*job.result())
        except (sqlite3.Error, OSError, ValueError, OverflowError) as exc:
            self.status.setText(str(exc))

    def render(self, rows, more, bins, missing, undated, marks, failures):
        old = self.selected()
        wanted = self.focus_id or (old and old["eid"])
        self.focus_id = None
        self.table.clear()
        self.info.clear()
        self.rows = rows
        self.prev.setEnabled(bool(self.history))
        self.next.setEnabled(more)
        if bins is not None:
            self.draw(bins)
            self.undated = undated
            self.failures = failures
        self.marks.clear()
        self.marks.addItem(tr("Bookmarks"))
        for lo, hi, event, body in marks:
            self.marks.addItem(body, (lo, hi, event))
        current = None
        self.table.setUpdatesEnabled(False)
        try:
            for row in rows:
                values = [to_iso(row["ns"], self.win.tz), row["module"] or "MACB",
                          row.get("summary") or row["label"] or row["macb"], row["path"], row["warning"] or ""]
                item = QTreeWidgetItem(self.table, values)
                indicators = row.get("ioc", {})
                tooltip(item, "\n".join([v for v in values if v] +
                                        [f"{key} = {value}" for value, key in indicators.items()]))
                if row["eid"] == wanted or (wanted == -1 and current is None):
                    current = item
        finally:
            self.table.setUpdatesEnabled(True)
        if current:
            self.table.setCurrentItem(current)
        total = sum(v for _, _, v in self.bins)
        self.status.setText(tr(MODES[self.query.mode]) + " · " +
            tr("Page {} · {} events in range · undated artifacts: {} · files without MACB: {}").format(
                len(self.history)+1, total, missing, self.undated) + " · " + (self.win.tz or "UTC") +
            " · " + tr("Failed operations in last run: {}").format(self.failures) +
            " · " + tr("Path and time matches are leads, not proof of causation."))

    def selected(self):
        i = self.table.indexOfTopLevelItem(self.table.currentItem()) if self.table.currentItem() else -1
        return self.rows[i] if 0 <= i < len(self.rows) else None

    def forward(self):
        if self.rows:
            self.history.append(self.query)
            last = self.rows[-1]
            self.query = replace(self.query, cursor=(last["ns"], last["eid"]))
            self.load(False)

    def back(self):
        if self.history:
            self.query = self.history.pop()
            self.load(False)

    def draw(self, bins):
        self.bins = bins
        while self.chart.count():
            self.chart.takeAt(0).widget().deleteLater()
        peak = max((v for _, _, v in bins), default=0)
        for low, high, count in bins:
            bar = QPushButton()
            bar.setMinimumWidth(1)
            bar.setFixedHeight(6 + int(55*log1p(count)/log1p(peak)) if peak else 6)
            bar.setStyleSheet("background:#287b92;border-radius:2px" if count else "background:#929ba4")
            bar.setToolTip(f"{to_iso(low, self.win.tz)} — {to_iso(high, self.win.tz)} · {count}")
            bar.clicked.connect(lambda _, a=low, b=high: self.go(replace(self.query, lo=a, hi=b, cursor=None)))
            self.chart.addWidget(bar, 1, Qt.AlignmentFlag.AlignBottom)

    def zoom(self, factor):
        if self.bins:
            lo, hi = self.bins[0][0], self.bins[-1][1]
            row = self.selected()
            center = row["ns"] if row else (lo+hi)//2
            if factor > 1:
                lo, hi = self.query.lo, self.query.hi
            span = max(1_000_000_000 if factor > 1 else 1, int((hi-lo)*factor/2))
            self.go(replace(self.query, lo=max(idx.MIN, center-span), hi=min(idx.MAX, center+span), cursor=None))

    def bookmark(self, interval):
        row = self.selected()
        if not self.bins or (not row and not interval):
            return
        low, high = (self.bins[0][0], self.bins[-1][1]) if interval else (row["ns"], row["ns"])
        sid = self.query.sid
        directory = self.directory
        note, ok = QInputDialog.getText(self, tr("Bookmark"), tr("Description"))
        if not ok or not note.strip() or directory != self.directory:
            return
        try:
            with closing(sqlite3.connect((directory / "case.db").absolute().as_uri()+"?mode=rw", uri=True)) as db:
                db.execute("PRAGMA trusted_schema=OFF")
                db.execute("INSERT INTO tl_marks(sid,lo,hi,event,body,created_ns) VALUES(?,?,?,?,?,?)",
                           (sid, low, high, None if interval else row["eid"], note.strip(), time.time_ns()))
                db.commit()
            self.load(False)
        except sqlite3.Error as exc:
            self.status.setText(str(exc))

    def restore(self, index):
        data = self.marks.itemData(index)
        if data:
            lo, hi, event = data
            self.go(idx.Query(self.query.sid, lo, hi), event)

    def details(self, *_):
        row = self.selected()
        if not row:
            return
        indicators = row.get("ioc", {})
        self.indicators.show_values(indicators or ({row["path"]: tr("Path")} if row["path"] else {}))
        values = [row["path"], row.get("summary") or "", row["label"] or row["macb"], "UTC " + to_iso(row["ns"])]
        if row["inode"] is not None:
            values.append(f"inode {row['inode']} · allocated={row['allocated']}")
        try:
            with case_snapshot(self.directory) as db:
                if row["aid"]:
                    raw = db.execute("SELECT data FROM artifacts WHERE id=?", (row["aid"],)).fetchone()
                    if raw:
                        values.append(f"#{row['aid']}")
                        data = json.loads(raw[0])
                        for fields in (data, data.get("fields")):
                            if isinstance(fields, dict):
                                values.extend(f"{k} = {v}" for k, v in fields.items()
                                              if isinstance(v, (int, str)) and k not in ("scan_source", "severity"))
                values.extend(f"{k} · {v}" for k, v in db.execute(
                    "SELECT kind,value FROM tl_links WHERE eid=? AND kind!='display'", (row["eid"],)))
        except (sqlite3.Error, ValueError, OSError) as exc:
            values.append(str(exc))
        self.info.setPlainText("\n".join(values))
