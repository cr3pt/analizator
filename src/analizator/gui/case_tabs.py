# FILE: src/analizator/gui/case_tabs.py
"""Timeline, annotations, report and audit verification for MainWindow (T-040c).

Kept out of app.py; it uses the window's case, target(), run(), tabs and artifacts.
"""
import time
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any
from zoneinfo import available_timezones

from PySide6.QtWidgets import QComboBox, QLineEdit, QPushButton, QTabWidget

from analizator.gui import jobs
from analizator.gui.casedata import in_range, load_timeline, parse_bound
from analizator.gui.dialogs import ask_text, message, pick_save
from analizator.gui.files_view import ERRORS
from analizator.gui.i18n import tr
from analizator.gui.tables import FilterTable

if TYPE_CHECKING:
    from analizator.gui.app import MainWindow

TIMELINE_COLUMNS = [("time", "Time"), ("macb", "MACB"), ("source", "Source"), ("kind", "Kind"),
                    ("path", "Path"), ("detail", "Detail")]
ANNOTATION_COLUMNS = [("type", "Type"), ("target", "Target"), ("text", "Text"), ("author", "Author"),
                      ("time", "Time")]
COMMON_ZONES = ["UTC", "Europe/Warsaw", "Europe/London", "America/New_York", "America/Los_Angeles", "Asia/Tokyo"]
EXPORTS = "exports"


class CaseTabs:
    def __init__(self, win: MainWindow, tabs: QTabWidget) -> None:
        self.win = win
        self.timeline = FilterTable(TIMELINE_COLUMNS)
        self.date_from, self.date_to = QLineEdit(), QLineEdit()
        for edit, hint in ((self.date_from, "from YYYY-MM-DD [HH:MM]"), (self.date_to, "to YYYY-MM-DD [HH:MM]")):
            edit.setPlaceholderText(tr(hint))
            edit.setClearButtonEnabled(True)
            edit.editingFinished.connect(self._range_changed)
        self.tz_box = QComboBox()
        self.tz_box.setEditable(True)
        self.tz_box.addItems(COMMON_ZONES + sorted(available_timezones() - set(COMMON_ZONES)))
        self.tz_box.setCurrentText(self.win.tz or "UTC")
        self.tz_box.setToolTip(tr("Time zone for every displayed time"))
        self.tz_box.activated.connect(lambda _i: self.set_tz(self.tz_box.currentText()))
        for i, widget in enumerate((self.date_from, self.date_to, self.tz_box)):
            self.timeline.toolbar.insertWidget(1 + i, widget)
        build = QPushButton(tr("Build timeline"))
        build.clicked.connect(self.build_timeline)
        self.timeline.toolbar.addWidget(build)
        self.timeline_file: str | None = None
        self.range_pred: Callable[[dict], bool] | None = None
        self.hidden: set[str] = set()
        self.annotations = FilterTable(ANNOTATION_COLUMNS)
        tabs.insertTab(2, self.timeline, tr("Timeline"))
        tabs.insertTab(3, self.annotations, tr("Notes && tags"))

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
        self.refresh()
        return True

    def _range_changed(self) -> None:
        try:
            start = parse_bound(self.date_from.text(), self.win.tz)
            stop = parse_bound(self.date_to.text(), self.win.tz, end=True)
        except ValueError as exc:
            message(self.win, str(exc))
            return
        self.range_pred = None if start is None and stop is None else (lambda row: in_range(row, start, stop))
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
        self.win.artifacts.predicate = rng
        self.timeline.apply()
        self.win.artifacts.apply()

    # -- refresh ------------------------------------------------------------------------------
    def refresh(self) -> None:
        self.win.refresh_artifacts()
        try:
            self.annotations.set_rows(self.win.case.annotations(self.win.tz) if self.win.case else [])
            if self.timeline_file is None and self.win.case is not None:
                found = sorted((self.win.case.dir / EXPORTS).glob("timeline-*.json"))
                self.timeline_file = str(found[-1]) if found else None
            self.timeline.set_rows(load_timeline(self.timeline_file, self.win.tz) if self.timeline_file else [])
        except (*ERRORS, UnicodeDecodeError) as exc:
            message(self.win, str(exc))

    def build_timeline(self) -> int:
        target = self.win.target()
        if self.win.case is None or target is None:
            message(self.win, "Open a case and select an evidence item first.")
            return 1
        out_dir = self.win.case.dir / EXPORTS
        out_dir.mkdir(exist_ok=True)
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
        if self.win.tabs.currentWidget() is self.win.artifacts and (row := self.win.artifacts.selected()):
            return "artifact", str(row["id"])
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

    def annotate(self, kind: str, text: str | None = None) -> int:
        target = self.current_target()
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
    def export_report(self, out: str | None = None) -> int:
        if self.win.case is None:
            return 1
        out = out or pick_save(self.win, "Report (.html or .pdf)", "HTML (*.html);;PDF (*.pdf)")
        if not out:
            return 1
        if not out.lower().endswith((".html", ".htm", ".pdf")):
            out += ".html"
        code = self.win.run(jobs.report_job(str(self.win.case.dir), out, self.win.examiner, self.win.tz,
                                            self._include_llm()))
        if code == 0:
            message(self.win, f"Report written:\n{out}", warning=False)
        elif code == 3:
            message(self.win, f"Report written, but the audit log FAILED verification:\n{out}")
        return code

    def _include_llm(self) -> bool:
        """Ask only when the case has stored LLM answers (T-045f); default: leave them out."""
        from PySide6.QtWidgets import QMessageBox

        from analizator.gui.assistant_model import history

        if self.win.case is None or not history(str(self.win.case.dir)):
            return False
        box = QMessageBox(QMessageBox.Icon.Question, tr("Report"), tr("LLM_REPORT_QUESTION"),
                          parent=self.win)
        box.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        box.setDefaultButton(QMessageBox.StandardButton.No)
        return box.exec() == QMessageBox.StandardButton.Yes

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
