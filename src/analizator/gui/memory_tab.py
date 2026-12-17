# FILE: src/analizator/gui/memory_tab.py
"""Memory tab (T-059d): memory dumps of the case and what their scans found. Shown once the case has a
memory dump; Analysis > Memory dump... adds one (background `memory scan`), Correlate with disk links
the selected dump with the image and partition open in Files (`memory correlate`)."""
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from PySide6.QtWidgets import QInputDialog, QMenu, QPushButton

from analizator.gui import jobs
from analizator.gui import memory_open as mo
from analizator.gui.dialogs import ask_yes, message, pick_open, pick_save
from analizator.gui.files_view import ERRORS
from analizator.gui.i18n import tr
from analizator.gui.memory_model import COLUMNS, dumps, memory_rows
from analizator.gui.tables import FilterTable

if TYPE_CHECKING:
    from analizator.gui.app import MainWindow

DUMP_FILTER = "Memory dumps (*.raw *.mem *.vmem *.lime *.dmp *.elf *.core *.bin);;All files (*)"


class MemoryTab:
    def __init__(self, win: MainWindow) -> None:
        self.win = win
        self.view = FilterTable(COLUMNS)
        self.rows: list[dict[str, Any]] = []
        add = QPushButton(tr("Add memory dump..."))
        add.clicked.connect(self.add_dump)
        self.correlate_btn = QPushButton(tr("Correlate with disk image"))
        self.correlate_btn.setToolTip(tr("CORRELATE_HINT"))
        self.correlate_btn.clicked.connect(self.correlate)
        self.view.toolbar.addWidget(add)
        self.view.toolbar.addWidget(self.correlate_btn)
        export = QPushButton(tr("Export memory"))
        menu = QMenu(export)
        menu.addAction(tr("Full record (JSON)")).triggered.connect(lambda: self.export("one"))
        menu.addAction(tr("All findings for dump (JSON)")).triggered.connect(lambda: self.export("all"))
        menu.addAction(tr("Exact search hit (BIN)")).triggered.connect(lambda: self.export("bin"))
        export.setMenu(menu)
        self.view.toolbar.addWidget(export)

    def export(self, mode: str) -> None:
        if self.win.case is None:
            return
        row = self.view.selected()
        if mode != "all" and not row:
            message(self.win, tr("Select an artifact first."))
            return
        if mode == "bin" and row and row["raw_kind"] != "memory_hit":
            message(self.win, tr("Select a search hit with an exact offset and length."))
            return
        dump = row["dump_path"] if row else self._pick_dump(tr("Dump to export"))
        if not dump:
            return
        ident = row["id"] if row else None
        name = f"memory-{ident}" if mode != "all" else "memory-findings"
        ext = "bin" if mode == "bin" else "json"
        out = pick_save(self.win, tr("Export memory"), f"{ext.upper()} (*.{ext})", f"{name}.{ext}")
        if out:
            case = str(self.win.case.dir)
            if mode == "one":
                if ident is None:
                    return
                self.win.run(jobs.artifact_job(case, int(ident), out, self.win.examiner))
            else:
                self.win.run(jobs.findings_job(case, dump, out, self.win.examiner, ident if mode == "bin" else None))

    def refresh(self) -> None:
        self.rows = []
        if self.win.case is not None:
            try:
                self.rows = memory_rows(self.win.case, self.win.tz)
            except ERRORS as exc:
                self.win._log(f"memory: {exc}")
        self.view.set_rows(self.rows)
        index = self.win.tabs.indexOf(self.view)
        count = len({r["dump_path"] for r in self.rows})
        if not count:
            if index >= 0:
                self.win.tabs.removeTab(index)
            return
        title = f"{tr('Memory')} ({count})"
        if index < 0:
            self.win.tabs.insertTab(self.win.tabs.indexOf(self.win.artifacts) + 1, self.view, title)
        else:
            self.win.tabs.setTabText(index, title)

    def add_dump(self, path: str | None = None, then: Callable[[int], object] | None = None) -> int:
        if self.win.case is None:
            message(self.win, tr("Open or create a case first."))
            return 1
        path = path or pick_open(self.win, tr("Memory dump"), tr(DUMP_FILTER))
        if not path:
            return 1
        return self.win.run_background(jobs.memory_scan_job(str(self.win.case.dir), path, self.win.examiner),
                                       then)

    def rescan(self) -> None:
        case = self.win.case
        if case is None or self.win.scanning:
            return
        # A cancelled first scan has an evidence entry but no memory_dump summary yet.
        try:
            paths = [ev.path for ev in case.evidence() if ev.format == "memory"]
        except ERRORS as exc:
            self.win._error(str(exc))
            return
        known = list(dict.fromkeys([*paths, *dumps(self.rows)]))
        if not known:
            path = pick_open(self.win, tr("Memory dump"), tr(DUMP_FILTER))
        elif len(known) == 1:
            path = known[0]
        else:
            path, ok = QInputDialog.getItem(self.win, tr("Rescan"), tr("Memory dump"), known, 0, False)
            if not ok:
                return
        if path and ask_yes(self.win, tr("Rescan"), tr("RESCAN_CONFIRM").format(path=path)):
            self.win.run_background(jobs.memory_scan_job(str(case.dir), path, self.win.examiner, rescan=True))

    def take_evidence(self, path: str) -> bool | None:
        """Evidence picked as a disk image that is a memory dump goes here (T-059h): None = not a dump,
        otherwise whether its memory scan started."""
        kind = mo.dump_kind(path)
        if kind is None:
            return None
        if self.win.case is None:
            message(self.win, tr("MEMORY_NO_CASE").format(name=Path(path).name, fmt=mo.kind_name(kind)))
            return False
        self.win._log(mo.detected_text(path, kind))
        message(self.win, mo.detected_text(path, kind), warning=False)
        return self.add_dump(path) == 0

    def open_failed(self, path: str, text: str) -> None:
        """A disk image that did not open: the plain reason, and for a file with no file system at all
        the offer to analyse it as a memory dump."""
        if not mo.is_no_fs_error(text):
            self.win._error(text)
            return
        self.win._log(text)
        if self.win.case is not None and mo.offer_memory(path, text):
            if ask_yes(self.win, tr("Memory dump"), tr("MEMORY_ASK").format(name=Path(path).name)):
                self.add_dump(path)
                return
        self.win._error(mo.no_fs_text(path, text))

    def _pick_dump(self, prompt: str = "") -> str | None:
        known = list(dict.fromkeys(r["dump_path"] for r in self.rows)) if prompt else dumps(self.rows)
        if len(known) <= 1:
            return known[0] if known else None
        choice, ok = QInputDialog.getItem(self.win, tr("Memory dump"), prompt or tr("Dump to correlate:"), known, 0, False)
        return choice if ok else None

    def correlate(self, dump: str | None = None) -> int:
        target = self.win.target()
        if self.win.case is None or target is None:
            message(self.win, tr("CORRELATE_HINT"))
            return 1
        dump = dump or self._pick_dump()
        if not dump:
            message(self.win, tr("Add a memory dump first."))
            return 1
        return self.win.run_background(jobs.memory_correlate_job(str(self.win.case.dir), dump, target,
                                                                 self.win.examiner))
