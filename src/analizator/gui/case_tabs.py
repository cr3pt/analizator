# FILE: src/analizator/gui/case_tabs.py
"""Timeline, annotations, report and audit verification for MainWindow (T-040c).

Kept out of app.py; it uses the window's case, target(), run(), tabs and artifacts.
"""
import time
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal
from zoneinfo import available_timezones

from PySide6.QtWidgets import QComboBox, QHBoxLayout, QPushButton, QTabWidget

from analizator.gui import jobs
from analizator.gui.alerts import Alerts
from analizator.gui.case_panel import EvidenceLocations, label
from analizator.gui.casedata import evtx_scan_origin, load_timeline, registered_evtx_evidence
from analizator.gui.dashboard import Dashboard
from analizator.gui.datefilter_bar import DateFilterBar
from analizator.gui.dialogs import ask_text, message, pick_save
from analizator.gui.file_type_findings import FileTypeFindings
from analizator.gui.files_view import ERRORS
from analizator.gui.filtered_export import save_table
from analizator.gui.i18n import tr
from analizator.gui.incident import super_timeline
from analizator.gui.indexed_timeline import IndexedTimeline
from analizator.gui.logon_view import Logons
from analizator.gui.relations_view import Relations
from analizator.gui.report_preview import review_report
from analizator.gui.tables import FilterTable
from analizator.gui.time_window import TimeWindow, TimeWindowBar, finding_time
from analizator.timeutil import to_iso

if TYPE_CHECKING:
    from analizator.gui.app import MainWindow

TIMELINE_COLUMNS = [("time", "Time"), ("origin", "Origin"), ("severity", "Severity"), ("id", "ID"),
                    ("macb", "MACB"), ("source", "Source"), ("kind", "Kind"),
                    ("evtx_record_status", "EVTX record status"), ("attack", "ATT&CK"),
                    ("path", "Path"), ("detail", "Detail"), ("timestamp_utc", "Event UTC"),
                    ("source_time", "Source clock"), ("source_time_utc", "Source clock in UTC"),
                    ("source_zone_status", "Source offset")]
ANNOTATION_COLUMNS = [("type", "Type"), ("target", "Target"), ("text", "Text"), ("author", "Author"),
                      ("time", "Time")]
COMMON_ZONES = ["UTC", "Europe/Warsaw", "Europe/London", "America/New_York", "America/Los_Angeles", "Asia/Tokyo"]
EXPORTS = "exports"


class CaseTabs:
    def __init__(self, win: MainWindow, tabs: QTabWidget) -> None:
        self.win = win
        self.indexed = IndexedTimeline(win)
        self.archive_pending = False
        self.timeline = FilterTable(TIMELINE_COLUMNS)
        self.timeline.compact(("origin", "id", "kind", "evtx_record_status", "attack", "timestamp_utc",
                               "source_time", "source_time_utc", "source_zone_status"))
        self.alerts = Alerts()
        self.alerts.opener = lambda row, _key: self.win.open_row(self.alerts, row, "detail", preview=False)
        self.file_types = FileTypeFindings()
        self.file_types.opener = lambda row, _key: self.win.open_row(self.file_types, row, "detail", preview=False)
        self.dashboard = Dashboard()
        self.dashboard.locate.connect(self.locate_event)
        self.logons = Logons(win)
        self.relations = Relations()
        self.relations.locate.connect(self.locate_event)
        self.relations.evidence_requested.connect(self.show_record_evidence)
        self.relations.members.opener = lambda row, key: self.win.open_row(self.relations.members, row, key)
        self.dashboard.opener = lambda row, key: self.win.open_row(self.dashboard, row, key)
        self.dates = DateFilterBar(lambda: self.win.tz)  # T-063c: also narrows the artifacts
        self.dates.changed.connect(self._range_changed)
        self.time_window: TimeWindow | None = None
        self.time_bars = [TimeWindowBar(self.resize_time_window, self.clear_time_window, table)
                          for table in (self.win.artifacts, self.alerts, self.file_types)]
        for table, bar in zip((self.win.artifacts, self.alerts, self.file_types), self.time_bars, strict=True):
            table.box.insertWidget(0, bar)
        self.timeline.box.insertWidget(0, self.dates)
        self.tz_box = QComboBox()
        self.tz_box.setEditable(True)
        self.tz_box.addItems(COMMON_ZONES + sorted(available_timezones() - set(COMMON_ZONES)))
        self.tz_box.setCurrentText(self.win.tz or "UTC")
        self.tz_box.setToolTip(tr("Time zone for every displayed time"))
        self.tz_box.activated.connect(lambda _i: self.set_tz(self.tz_box.currentText()))
        self.timeline.toolbar.insertWidget(1, self.tz_box)
        build = QPushButton(tr("Build disk export…"))
        build.clicked.connect(self.export_disk_timeline)
        self.timeline.toolbar.addWidget(build)
        for view, table in (("timeline", self.timeline), ("artifacts", self.win.artifacts)):
            export = QPushButton(tr("Export table view…"))
            export.setToolTip(tr("Save visible rows and applied filters, not a full case report"))
            export.clicked.connect(lambda _checked=False, view=view: self.export_table_view(view))
            table.toolbar.addWidget(export)
        self.timeline_file: str | None = None
        self.disk_source_loaded = False
        self.exports = QComboBox()
        self.exports.setMinimumContentsLength(20)
        self.exports.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.exports.activated.connect(self._select_export)
        self.coverage = label(wrap=False)
        sources = QHBoxLayout()
        sources.addWidget(label(tr("Disk events"), wrap=False))
        sources.addWidget(self.exports, 1)
        sources.addWidget(self.coverage)
        self.timeline.box.insertLayout(1, sources)
        self.range_pred: Callable[[dict], bool] | None = None
        self.hidden: set[str] = set()
        self.annotations = FilterTable(ANNOTATION_COLUMNS)
        tabs.setObjectName("workspaceTabs")
        tabs.tabBar().setExpanding(False)
        sections = (
            (self.alerts, "ALERTS", "Review individual findings that need attention"),
            (self.file_types, "File type discrepancies", "Review files with content or names that contradict their extensions"),
            (self.indexed, "Timeline", "Indexed disk events by evidence source"),
            (self.timeline, "Case archive", "Sort evidence and artifacts by recorded time"),
            (self.annotations, "Notes && tags", "Review notes, tags and bookmarks in this case"),
            (self.dashboard, "Incident overview", "See findings by severity, category and source"),
            (self.relations, "Correlations", "Compare records and inspect their source evidence"),
            (self.logons, "Logons", "Review network logons, sessions and their source records"),
        )
        for index, (section, title, hint) in enumerate(sections, start=2):
            position = tabs.insertTab(index, section, tr(title))
            tabs.setTabToolTip(position, tr(hint))
        for index, hint in ((0, "Browse and preview files from the selected partition"), (1, "Review the records found by analysis"),
                            (tabs.count() - 1, "See progress, warnings and errors")):
            if 0 <= index < tabs.count():
                tabs.setTabToolTip(index, tr(hint))
        tabs.currentChanged.connect(self._tab_changed)

    def _tab_changed(self, index: int) -> None:
        if self.win.tabs.widget(index) is self.timeline and self.archive_pending:
            self._events()
        if self.win.tabs.widget(index) is self.logons:
            self.logons.populate()
        if self.win.tabs.widget(index) is self.relations:
            self.relations.populate()

    def locate_event(self, ident: int) -> None:
        if self.indexed.locate(ident):
            return
        if self.archive_pending:
            self._events()
        for i, row in enumerate(self.timeline.model.rows):
            if row.get("id") == ident:
                self.win.tabs.setCurrentWidget(self.timeline)
                self.timeline.view.selectRow(i)
                self.timeline.view.scrollTo(self.timeline.model.index(i, 0))
                return
        message(self.win, tr("Event hidden by timeline filters."))

    def show_record_evidence(self, row: dict) -> None:
        case = self.win.case
        if case is None:
            return
        try:
            target = registered_evtx_evidence(row, case.evidence())
        except ERRORS as exc:
            message(self.win, str(exc))
            return
        if target is None:
            hint = ("No matching evidence registration for this scan." if evtx_scan_origin(row)
                    else "This record has no saved link to the evidence scanned.")
            message(self.win, tr(hint))
            return
        dialog = EvidenceLocations(self.win, [target])
        dialog.exec()
        dialog.deleteLater()

    # -- time zone and range ------------------------------------------------------------------
    def set_tz(self, tz: str) -> bool:
        tz = tz.strip()
        if tz not in available_timezones() and tz != "UTC":
            message(self.win, f"unknown time zone {tz!r}")
            self.tz_box.setCurrentText(self.win.tz or "UTC")
            return False
        self.win.tz = None if tz == "UTC" else tz
        self.tz_box.setCurrentText(tz)
        if self.win.session:
            self.win.session.tz = self.win.tz
        self.dates.tz_changed()
        self.win.files.dates.tz_changed()
        self.refresh()
        return True

    def narrow_to_time(self, stamp: int) -> None:
        self._set_time_window(TimeWindow(stamp))

    def resize_time_window(self, before: int, after: int) -> None:
        if self.time_window is not None:
            self._set_time_window(TimeWindow(self.time_window.anchor_ns, before, after))

    def clear_time_window(self) -> None:
        if self.time_window is not None:
            self.dates.clear()

    def _set_time_window(self, window: TimeWindow) -> None:
        if window == self.time_window:
            return
        self.time_window = window
        rule = window.rule()
        assert rule.start is not None and rule.stop is not None
        # The existing date filter gets explicit UTC bounds and retains the
        # exact nanoseconds even when the display timezone changes.
        self.dates.set_values("any", "between", to_iso(rule.start), to_iso(rule.stop))
        self.dates.apply()

    def _range_changed(self) -> None:
        rule = self.dates.rule()
        self.range_pred = None if rule is None else rule.timeline
        if self.time_window is not None and rule != self.time_window.rule():
            self.time_window = None
        for bar in self.time_bars:
            bar.set_window(self.time_window)
        anchored = self.time_window is not None
        self.win.artifacts.predicate = (None if rule is None else
                                        lambda row: rule.hit(finding_time(row) if anchored else row.get("ts_ns")))
        # Preserve the existing timeline-only control's scope unless a
        # finding explicitly originated the shared time window.
        for table in (self.alerts, self.file_types):
            table.predicate = (lambda row: rule.hit(finding_time(row))) if rule is not None and anchored else None
        self.logons.refresh()
        self._apply_predicates()

    def set_hidden(self, paths: set[str]) -> None:
        """Timeline: leave out filesystem events of these (printable) paths; artifacts stay."""
        self.hidden = paths
        self._apply_predicates()

    def _apply_predicates(self) -> None:
        rng, hidden = self.range_pred, self.hidden

        def keep(row: dict) -> bool:
            return (rng is None or rng(row)) and not (row.get("source") == "fs" and row.get("path") in hidden)

        self.timeline.predicate = keep if rng is not None or hidden else None
        self.timeline.apply()
        for table in (self.win.artifacts, self.alerts, self.file_types):
            table.apply()

    # -- refresh ------------------------------------------------------------------------------
    def refresh(self) -> None:
        self.win.refresh_artifacts()
        self.dashboard.refresh(self.win.artifacts.all_rows)
        self.logons.refresh()
        self.relations.set_case_directory(self.win.case.dir if self.win.case else None)
        self.relations.refresh(self.win.artifacts.all_rows)
        self.timeline.set_rows([])
        self.coverage.clear()
        try:
            self.annotations.set_rows(self.win.case.annotations(self.win.tz) if self.win.case else [])
            self._exports()
            self.archive_pending = self.indexed.refresh(self.win.case) and self.win.tabs.currentWidget() is not self.timeline
            if not self.archive_pending:
                self._events()
        except (*ERRORS, UnicodeDecodeError) as exc:
            message(self.win, str(exc))

    def _exports(self) -> None:
        self.exports.clear()
        self.exports.addItem(tr("Case artifacts only"), None)
        case = self.win.case
        if case is None:
            self.timeline_file = None
            return
        files = [p for p in (case.dir / EXPORTS).glob("timeline-*.json") if p.is_file() and not p.is_symlink()]
        files.sort(key=lambda p: (p.stat().st_mtime_ns, p.name), reverse=True)
        for path in files:
            self.exports.addItem(path.name, str(path))
        index = self.exports.findData(self.timeline_file) if self.timeline_file else 0
        self.exports.setCurrentIndex(max(0, index))
        self.timeline_file = self.exports.currentData()

    def _select_export(self, index: int) -> None:
        self.timeline_file = self.exports.itemData(index)
        self._events()

    def _events(self) -> None:
        self.archive_pending = False
        disk = []
        error = ""
        self.disk_source_loaded = False
        if self.timeline_file:
            try:
                disk = load_timeline(self.timeline_file, self.win.tz)
                self.disk_source_loaded = True
            except (*ERRORS, OverflowError, UnicodeDecodeError) as exc:
                error = str(exc)
        rows, missing = super_timeline(disk, self.win.artifacts.all_rows)
        self.timeline.set_rows(rows)
        self.coverage.setText(tr("Undated artifacts excluded: {}").format(missing))
        if error:
            message(self.win, error)

    def build_timeline(self) -> int:
        if self.indexed.refresh(self.win.case):
            self.win.tabs.setCurrentWidget(self.indexed)
            return 0
        self.win.tabs.setCurrentWidget(self.timeline)
        return 0 if self.win.case is not None else 1

    def export_disk_timeline(self) -> int:
        target = self.win.target()
        if self.win.case is None or target is None:
            message(self.win, "Open a case and select an evidence item first.")
            return 1
        out_dir = self.win.case.dir / EXPORTS
        out_dir.mkdir(mode=0o700, exist_ok=True)
        part = "all" if target.partition is None else str(target.partition)
        out = out_dir / f"timeline-{Path(target.image).stem}-p{part}-v{target.volume}-{time.strftime('%Y%m%d-%H%M%S')}.json"
        code = self.win.run(jobs.timeline_job(str(self.win.case.dir), target, str(out), self.win.examiner))
        if code == 0:
            self.timeline_file = str(out)
            self.refresh()
            self.win.tabs.setCurrentWidget(self.timeline)
        return code

    # -- annotations --------------------------------------------------------------------------
    def current_target(self) -> tuple[str, str] | None:
        """What a note or tag applies to: the selected artifact, the selected file, or the evidence."""
        current = self.win.tabs.currentWidget()
        if current is self.logons:
            item = self.logons.members.selected()
            return ("artifact", str(item["id"])) if item else None
        if current is self.relations:
            item = self.relations.members.selected()
            return ("artifact", str(item["id"])) if item else None
        if current in (self.dashboard, self.alerts, self.file_types):
            item = current.selected()
            return ("artifact", str(item["id"])) if item else None
        if current is self.indexed:
            event = self.indexed.selected()
            return ("artifact", str(event["aid"])) if event and event["aid"] else None
        if current is self.timeline or current is self.win.artifacts:
            row = self.timeline.selected() if current is self.timeline else self.win.artifacts.selected()
            if row and row.get("id"):
                return "artifact", str(row["id"])
            if current is self.timeline:
                return None
        ev = self.evidence_id()
        if ev is None:
            return None
        path = self.win.files.current_path() if self.win.tabs.currentWidget() is self.win.files else None
        return ("file", f"{ev}:{path}") if path else ("evidence", str(ev))

    def evidence_id(self) -> int | None:
        if self.win.case is None or self.win.image is None:
            return None
        ids = [e.id for e in self.win.case.evidence() if e.path == self.win.image]
        return ids[-1] if ids else None

    def annotate(self, kind: str, text: str | None = None, *, target: tuple[str, str] | None = None) -> int:
        target = self.current_target() if target is None else target
        if self.win.case is None or target is None:
            message(self.win, "Select an artifact, a file or an evidence item of the open case first.")
            return 1
        label = f"{target[0]} {target[1]}"
        if text is None:
            text = ask_text(self.win, kind.capitalize(), f"{kind.capitalize()} for {label}:")
            if not text:
                return 1
        case = str(self.win.case.dir)
        if kind == "tag":
            job = jobs.tag_job(case, target, text, self.win.examiner)
        elif kind == "note":
            job = jobs.note_job(case, target, text, self.win.examiner)
        else:
            if target[0] != "file":
                message(self.win, "Bookmarks are for files: select one in the Files tab.")
                return 1
            ev, _, path = target[1].partition(":")
            job = jobs.bookmark_job(case, int(ev), path, text, self.win.examiner)
        code = self.win.run(job)
        self.refresh()
        return code

    # -- report and audit ---------------------------------------------------------------------
    def export_table_view(self, view: Literal["artifacts", "timeline"], out: str | None = None) -> int:
        if self.win.case is None:
            return 1
        table = self.timeline if view == "timeline" else self.win.artifacts
        out = out or pick_save(self.win, tr("Export table view (includes filter values)"), "JSON (*.json)",
                               str(self.win.case.dir / f"{view}-view.json"))
        if not out:
            return 1
        if not out.lower().endswith(".json"):
            out += ".json"
        try:
            save_table(out, table, view=view, display_tz=self.win.tz, date=self.dates.rule(),
                       disk_events=self.timeline_file is not None, disk_source_loaded=self.disk_source_loaded,
                       hidden_known_paths=bool(self.hidden))
        except (*ERRORS, OverflowError) as exc:
            message(self.win, str(exc))
            return 1
        return 0

    def export_report(self, out: str | None = None) -> int:
        if self.win.case is None:
            return 1
        out = out or pick_save(self.win, tr("Full case report (ignores table filters)"),
                               "HTML (*.html);;PDF (*.pdf);;JSON (*.json)")
        if not out:
            return 1
        if not out.lower().endswith((".html", ".htm", ".pdf", ".json")):
            out += ".html"
        case = self.win.case
        try:
            options = review_report(self.win, case.db_path, out, self.win.tz)
        except ERRORS as exc:
            message(self.win, str(exc))
            return 1
        if options is None or self.win.case is not case:
            return 1
        code = self.win.run(jobs.report_job(str(case.dir), out, self.win.examiner, self.win.tz,
                                            options.include_llm, max_rows=options.max_rows))
        if code == 0:
            message(self.win, f"Report written:\n{out}", warning=False)
        elif code == 3:
            message(self.win, f"Report written, but the audit log FAILED verification:\n{out}")
        return code

    def verify_audit(self) -> Any:
        if self.win.case is None:
            return None
        res = self.win.case.verify()
        self.win._log(f"audit-verify: {'OK' if res.ok else 'FAILED'} entries={res.entries} head={res.head} "
                  f"error={res.error or '-'}")
        if res.ok:
            message(self.win, f"Audit log OK: {res.entries} entries\nhead {res.head}", warning=False)
        else:
            message(self.win, f"Audit log FAILED at line {res.line}: {res.error}\n"
                          f"{res.entries} valid entries before it")
        return res
