# FILE: src/analizator/gui/app.py
"""PySide6 main window (T-020c, T-040b): the whole case workflow without a terminal.

Reading evidence goes through gui/model.Session (sandboxed worker). Every change to a case runs as
the matching CLI command in a child process (gui/jobs.py, gui/runner.py), so the audit log is the
same as in the terminal. Every QLabel is PLAIN text; evidence strings never reach rich text.
"""
import json
import os
import re
import secrets
import shlex
import sqlite3
import sys
from collections.abc import Callable
from contextlib import suppress
from dataclasses import replace
from functools import partial
from pathlib import Path

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QAction, QIcon
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QDialogButtonBox,
    QDockWidget,
    QHBoxLayout,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QStackedWidget,
    QStyle,
    QTabWidget,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from analizator import case_scans
from analizator.case_evidence_status import path_availability
from analizator.case_index import Results, Volume, stamp
from analizator.cli_output import format_import_counts
from analizator.commands import Case, _os_user
from analizator.commands_fs import printable
from analizator.gui import (
    actions,
    archive_pdf,
    case_credentials,
    i18n,
    jobs,
    known_view,
    runner,
    scan_awake,
    scan_supplement,
    theme,
    view_state,
    vm_scan,
)
from analizator.gui import case_scans as scan_history_view
from analizator.gui.auto_rules import AutoRules
from analizator.gui.background import BackgroundJob, ScanStatus, on_finish
from analizator.gui.case_fields import ask_new_case
from analizator.gui.case_key_dialog import open_case_keys
from analizator.gui.case_key_file import NAME as KEY_FILE_NAME
from analizator.gui.case_key_file import CaseKeyFile
from analizator.gui.case_panel import (
    CasePanel,
    EvidenceLocations,
    StartPage,
    label,
    location_status,
)
from analizator.gui.case_tabs import CaseTabs
from analizator.gui.casedata import CaseView, Evidence
from analizator.gui.diagnostic_log import DiagnosticLog
from analizator.gui.dialogs import (
    ask_text,
    ask_unlock,
    ask_yes,
    is_locked_error,
    message,
    pick_dir,
    pick_open,
    pick_save,
)
from analizator.gui.documents_view import Documents
from analizator.gui.files_view import ERRORS, FilesView
from analizator.gui.filter_popup import evidence_tooltip
from analizator.gui.finding_menu import FindingMenus
from analizator.gui.i18n import tr
from analizator.gui.index_view import IndexView
from analizator.gui.interrupted_scan import browse as browse_interrupted
from analizator.gui.live_hits import LiveHitView
from analizator.gui.live_review_dialog import LiveReviewDialog
from analizator.gui.mail_tab import MailTab
from analizator.gui.memory_model import dump_paths
from analizator.gui.memory_tab import MemoryTab
from analizator.gui.model import Session, partition_label
from analizator.gui.open_task import OpenCancelled, run_open
from analizator.gui.partition_dialog import PartitionDialog
from analizator.gui.program_updates import ProgramUpdates
from analizator.gui.scan_dialog import ScanDialog
from analizator.gui.scan_options import KnownPass, ScanOptions, settings_key
from analizator.gui.scan_progress import ScanProgressWindow
from analizator.gui.tables import FilterTable
from analizator.imageio import sniff
from analizator.interrupted_scan import remember as remember_interrupted
from analizator.isolated import media_digests
from analizator.live_review import Review, list_reviews, save_review
from analizator.scan_scope import Scope

ARTIFACT_COLUMNS = [("id", "ID"), ("severity", "Severity"), ("module", "Module"), ("kind", "Kind"),
                    ("evtx_record_status", "EVTX record status"), ("path", "Path"), ("time", "Time"),
                    ("attack", "ATT&CK"), ("tags", "Tags"),
                    ("detail", "Detail"), ("timestamp_utc", "Event UTC"), ("source_time", "Source clock"),
                    ("source_time_utc", "Source clock in UTC"), ("source_zone_status", "Source offset")]
EVIDENCE_ROLE = Qt.ItemDataRole.UserRole
FORMAT_ROLE = EVIDENCE_ROLE + 1
EVIDENCE_ID_ROLE = EVIDENCE_ROLE + 2
LABEL_ROLE = EVIDENCE_ROLE + 3


class MainWindow(QMainWindow):
    def __init__(self, image: str | None = None, case: str | None = None, tz: str | None = None, *,
                 saved_results: bool = False) -> None:
        super().__init__()
        self.setWindowTitle("analizator")
        self.tz = tz
        self.examiner = _os_user()
        self.case: CaseView | None = None
        self._locations: tuple[Evidence, ...] = ()
        self.session: Session | None = None
        self.image: str | None = None
        self.planned_source: tuple[str, int | None, int] | None = None
        self.deferred_source: list | None = None
        self._restoring_saved_disk = False
        self.saved_scans: tuple[case_scans.ScanRun, ...] = ()
        self.saved_scans_verified = True
        self._followup_scans: tuple[case_scans.ScanRun, ...] = ()
        self.unlocks: dict[str, jobs.Unlock] = {}  # image -> password/key, in memory only
        self._session_recovery: dict[int | None, jobs.Unlock] = {}
        self.key_file: CaseKeyFile | None = None
        self._key_file_prompted = False
        self.known: set[str] = set()  # known-good (NSRL) paths of the opened filesystem
        self.hide_known = known_view.initial()
        self.files = FilesView()
        self.files.failed.connect(self._error)
        self.files.export_requested.connect(self.export_files)
        self.files.hashlist_requested.connect(self.hash_list)
        self.files.file_sha256_requested.connect(self.copy_file_sha256)
        self.files.file_history_requested.connect(self.show_file_scan_history)
        self.files.search_requested.connect(self.search_contents)
        self.files.archive_pdf_requested.connect(self.inspect_image_archive)
        self.files.vm_scan_requested.connect(self.inspect_image_vm)
        self.files.vm_custom_requested.connect(self.inspect_image_vm_custom)
        self.files.archive_documents_requested.connect(self.inspect_image_archive_documents)
        self.artifacts = FilterTable(ARTIFACT_COLUMNS, split_header=True)
        self.artifacts.compact(("id", "module", "evtx_record_status", "attack", "tags", "timestamp_utc",
                                "source_time", "source_time_utc", "source_zone_status"))
        export = QPushButton(tr("Export JSON"))
        export.clicked.connect(self.export_artifact)
        self.artifacts.toolbar.addWidget(export)
        marked = QPushButton(tr("Export marked…"))
        marked.clicked.connect(self.export_marked)
        self.artifacts.toolbar.addWidget(marked)
        drafts = QPushButton(tr("Review drafts…"))
        drafts.clicked.connect(self.review_drafts)
        self.artifacts.toolbar.addWidget(drafts)
        saved_scans = QPushButton(tr("Saved scans…"))
        saved_scans.clicked.connect(self.show_saved_scans)
        self.artifacts.toolbar.addWidget(saved_scans)
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.log.setMaximumBlockCount(20000)
        self.diagnostic_log = DiagnosticLog(self.log)
        self.tabs = QTabWidget()
        for widget, title in ((self.files, "Files"), (self.artifacts, "Artifacts"), (self.diagnostic_log, "Log")):
            self.tabs.addTab(widget, tr(title))
        self.ct = CaseTabs(self, self.tabs)
        self.vm_history = vm_scan.HistoryTab()
        self.vm_history.current_target = self._vm_open_target
        self.tabs.addTab(self.vm_history, "VM")
        vm_queue = QPushButton("Kolejka VM · ClamAV…")
        vm_queue.clicked.connect(self.inspect_clamav_queue)
        self.ct.alerts.toolbar.addWidget(vm_queue)
        for table, alerts in ((self.artifacts, False), (self.ct.alerts, True)):
            interrupted = QPushButton(tr("Interrupted scans…"))
            interrupted.clicked.connect(lambda _checked=False, alerts=alerts: self.show_interrupted(alerts))
            table.toolbar.addWidget(interrupted)
        self.finding_menus = FindingMenus(self)
        self.files.process_tree_requested.connect(self.finding_menus.file_tree)
        self.files.creation_requested.connect(self.finding_menus.file_creation)
        self.files.scan_busy = lambda: self.scanning
        self.files.analysis_ready = self.finding_menus.files_ready
        self.files.pdf_archive = self.finding_menus._is_pdf_archive
        self.files.explain_files_requested.connect(self.finding_menus.files)
        self.live_hits = LiveHitView(self.artifacts, self.ct.alerts, self.review_hit, file_types=self.ct.file_types)
        self.review_windows: dict[tuple[Path, str], LiveReviewDialog] = {}
        self.documents = Documents(self)
        self.mail = MailTab(self)  # tab shown only when mail stores are found (T-055c)
        self.memory = MemoryTab(self)  # tab shown only when the case has memory dumps (T-059d)
        self.artifacts.opener = lambda row, key: self.open_row(self.artifacts, row, key)
        self.ct.timeline.opener = lambda row, key: self.open_row(self.ct.timeline, row, key)
        self.tabs.setDocumentMode(True)
        self._build_case_dock()
        self._build_central()
        self.actions_by_name = actions.build(self)
        self.documents.refresh_detections()
        self._update_actions()
        self.status = label(tr("Ready"), wrap=False)
        self.statusBar().addWidget(self.status, 1)
        self.scan_job: BackgroundJob | None = None
        self.scan_case: Path | None = None
        self.scan_status = ScanStatus()
        self.scan_progress = ScanProgressWindow(self)
        self._scan_progress_pinned = False
        self.scan_progress.pin_btn.show()
        self.scan_progress.pin_requested.connect(self._toggle_scan_progress_pin)
        self.scan_progress.close_pinned_requested.connect(self._close_pinned_scan_progress)
        self.scan_status.cancel_requested.connect(self.cancel_background)
        self.scan_status.progress_btn.clicked.connect(lambda: self.show_scan_progress(focus_active=True))
        self.scan_status.show_btn.clicked.connect(lambda: self.tabs.setCurrentWidget(self.artifacts))
        self.statusBar().addPermanentWidget(self.scan_status)
        self.statusBar().addPermanentWidget(label(tr("STATUS_READONLY"), "muted", wrap=False))
        self._job_depth = 0
        self.auto_rules = AutoRules(self, self.update_idle, self._log, self._refresh_rules_summary)
        self.rules_status = label(tr("Refreshing installed rules…"), "muted", wrap=False)
        self.statusBar().addPermanentWidget(self.rules_status)
        self.rules_status.hide()
        self.auto_rules.running_changed.connect(self.rules_status.setVisible)
        self.program_updates = ProgramUpdates(self, self.update_idle)
        if case:
            self.open_case(case, load_evidence=False)
        if image:
            if self.case and not saved_results:
                self._case_keys(self.case)
            self.load_image(image)

    # -- layout -------------------------------------------------------------------------------
    def _build_case_dock(self) -> None:
        self.panel = CasePanel()
        self.evidence, self.parts, self.volume = self.panel.evidence, self.panel.parts, self.panel.volume
        self.evidence.currentItemChanged.connect(self._evidence_changed)
        self.panel.locations.clicked.connect(self.show_evidence_locations)
        self.panel.open_saved.clicked.connect(self.open_saved_evidence)
        self.parts.currentIndexChanged.connect(self._partition_changed)
        self.volume.valueChanged.connect(self._partition_changed)
        self.snapshot = self.panel.snapshot
        self.snapshot.currentIndexChanged.connect(self._snapshot_changed)
        self.case_dock = QDockWidget(tr("Case"), self)
        self.case_dock.setObjectName("case")
        self.case_dock.setFeatures(QDockWidget.DockWidgetFeature.NoDockWidgetFeatures)
        self.case_dock.setWidget(self.panel)
        title = QWidget(self.case_dock)
        title.setObjectName("caseDockTitle")
        title_layout = QHBoxLayout(title)
        title_layout.setContentsMargins(8, 3, 5, 3)
        title_layout.addWidget(label(tr("Case"), "heading"))
        title_layout.addStretch(1)
        self.case_fold = QToolButton(title)
        self.case_fold.setArrowType(Qt.ArrowType.LeftArrow)
        self.case_fold.setToolTip(tr("Hide case panel"))
        self.case_fold.setAccessibleName(tr("Hide case panel"))
        self.case_fold.clicked.connect(lambda: self._set_case_panel(False))
        title_layout.addWidget(self.case_fold)
        self.case_dock.setTitleBarWidget(title)

        self._case_panel_open = True
        self.case_panel_action = QAction(tr("Case panel"), self)
        self.case_panel_action.setCheckable(True)
        self.case_panel_action.triggered.connect(self._set_case_panel)
        self.addDockWidget(Qt.DockWidgetArea.LeftDockWidgetArea, self.case_dock)
        self._apply_case_panel()

    def _set_case_panel(self, visible: bool) -> None:
        self._case_panel_open = visible
        self._apply_case_panel()

    def _apply_case_panel(self) -> None:
        available = self.case is not None or self.session is not None
        shown = available and self._case_panel_open
        self.case_dock.setVisible(shown)
        self.case_panel_action.setEnabled(available)
        self.case_panel_action.setChecked(shown)
        tip = tr("Hide case panel") if shown else tr("Show case panel")
        arrow = QStyle.StandardPixmap.SP_ArrowLeft if shown else QStyle.StandardPixmap.SP_ArrowRight
        self.case_panel_action.setIcon(self.style().standardIcon(arrow))
        self.case_panel_action.setToolTip(tip)
        self.case_panel_action.setStatusTip(tip)

    def _build_central(self) -> None:
        self.start_page = StartPage([("Open evidence...", "Step-by-step wizard", self.open_wizard),
                                     ("Open case...", "A case directory (*.noindex)", self.open_case_dialog),
                                     ("Browse image (no case)...", "Nothing is recorded", self.browse_image)])
        self.central = QStackedWidget()
        self.central.addWidget(self.start_page)
        self.central.addWidget(self.tabs)
        self.setCentralWidget(self.central)

    def _update_actions(self) -> None:
        self.actions_by_name["interesting"].setEnabled(self.files.session is not None)
        self.actions_by_name["forget_recovery"].setEnabled(self.case is not None)
        for name in ("index", "add", "tag", "note", "bookmark", "report", "verify", "assistant", "memory"):
            self.actions_by_name[name].setEnabled(self.case is not None)
        for name in ("scan", "timeline", "correlate", "export", "hashlist", "convert"):
            self.actions_by_name[name].setEnabled(self.case is not None and self.session is not None)
        can_rescan = self.case is not None and not self.scanning
        current = self.evidence.currentItem()
        logical = current is not None and current.data(FORMAT_ROLE) == "ad1"
        self.actions_by_name["rescan"].setEnabled(can_rescan and not logical)
        self.actions_by_name["match_ad1"].setEnabled(can_rescan and logical)
        self.actions_by_name["rescan_memory"].setEnabled(can_rescan)
        disk_open = self.session is not None and self.files.session is self.session
        pending = None if disk_open else self._saved_disk_item()
        self.actions_by_name["scan"].setEnabled(can_rescan and (disk_open or pending is not None))
        followup = self._followup_target() if can_rescan and not logical else None
        known = KnownPass.ready(self.case.dir, followup) if self.case and followup else None
        self.actions_by_name["known_files"].setEnabled(known is not None)
        self.actions_by_name["deep_search"].setEnabled(bool(
            followup and not known and MainWindow._deep_ready(self._followup_scans, followup)))
        self.panel.open_saved.setVisible(pending is not None)
        self.panel.open_saved.setEnabled(can_rescan)
        if pending is None:
            self.panel.saved_scope.hide()
        else:
            title = str(pending.data(LABEL_ROLE))
            scope = self.deferred_source
            if scope is not None and scope[0] == pending.data(EVIDENCE_ROLE):
                part = tr("whole image") if scope[1] is None else f"{tr('Partition')} {scope[1]}"
                title += f" · {part}"
                if scope[2]:
                    title += f" · {tr('Volume')} {scope[2]}"
                if scope[4] is not None:
                    title += f" · VSS {scope[4]}"
                elif scope[3]:
                    title += f" · {printable(scope[3])}"
            self.panel.saved_scope.setText(tr("Saved media: {scope}").format(scope=title))
            self.panel.saved_scope.show()
        opened = self.case is not None or self.session is not None
        self.central.setCurrentWidget(self.tabs if opened else self.start_page)
        self._apply_case_panel()

    def _error(self, text: str) -> None:
        message(self, text)

    # -- case ---------------------------------------------------------------------------------
    def new_case_dialog(self) -> None:
        path = ask_new_case(self)
        if path and self.new_case(path):
            self.add_image_dialog()

    def new_case(self, path: str, *, expected_directory: tuple[int, int] | None = None) -> bool:
        directory = jobs.case_dir(path)
        try:
            Case(directory, self.examiner, allow_indexing=False, expected_directory=expected_directory).close()
        except ERRORS as exc:
            self._error(str(exc))
            return False
        self._log(f"case created: {directory}")
        return self.open_case(directory)

    def open_case_dialog(self) -> None:
        path = pick_dir(self, tr("Open case directory (*.noindex)"))
        if not path:
            return
        # Merely reopening the case never touches evidence or asks for its keys.
        if self.key_file is None:
            self._key_file_prompted = False
        self.open_case(path, load_evidence=False)

    def show_saved_scans(self) -> None:
        if self.case is not None:
            scans, verified = case_scans.read(self.case.dir, include_warning_details=True)
            scan_history_view.show(self, scans, verified, self.tz)

    def _read_saved_scans(self) -> None:
        self.saved_scans, self.saved_scans_verified = case_scans.read(self.case.dir) if self.case else ((), True)

    def open_case(self, directory: str, *, key_file_checked: bool = False, load_evidence: bool = True) -> bool:
        try:
            view = CaseView(directory)
            evidence = view.evidence()
        except ERRORS as exc:
            self._error(str(exc))
            return False
        view_state.save(self)
        if self.case is None or self.case.dir.resolve() != view.dir.resolve():
            self.ct.clear_time_window()
            self._session_recovery.clear()
            self.scan_status.clear_details()
            if self.key_file is None or self.key_file.directory != view.dir.resolve():
                self.key_file = None
            self._key_file_prompted = self.key_file is not None
        self.documents.reset()
        self.files.clear()
        self.files.dates.clear()
        if self.session:
            self.session.close()
        self.session = None
        self.image = None
        self.parts.clear()
        self.mail.image_changed()
        self.case = view
        self._locations = tuple(evidence)
        self._followup_scans = ()
        self._read_saved_scans()
        self.status.setToolTip("")
        self.status.setText(tr("Ready"))
        state = view_state.read(self)
        source = [*self.planned_source, None, None] if self.planned_source else state.get("source")
        if not load_evidence:
            source = view_state.last_disk(self) or view_state.disk_scope(source)
            if source is None:
                source = next((scope for scan in self.saved_scans if (scope := scan.disk_source())), None)
        self.deferred_source = source if not load_evidence else None
        if sys.platform == "darwin" and not view.name.endswith(jobs.NOINDEX):
            self._error("This case directory does not end with .noindex: Spotlight may index it and "
                        "commands that change the case will refuse to run. Rename it in Finder.")
        # Passphrase belongs to the case, not to an image's first (often wrong) partition.
        # The unlocked store is only consulted later for an exact, verified BitLocker scope.
        if key_file_checked:
            self._key_file_prompted = True
        if load_evidence:
            self._case_keys(view)
        self.evidence.blockSignals(True)
        self.evidence.clear()
        scanned = set(dump_paths(view))
        for ev in evidence:
            if ev.format == "memory" or ev.path in scanned:
                continue  # memory dumps live in the Memory tab (T-059d), not in Files
            item = QListWidgetItem(printable(ev.label))
            item.setData(LABEL_ROLE, item.text())
            item.setToolTip(evidence_tooltip(printable(f"{ev.path}\nsize {ev.size}\nsha256 {ev.sha256}")))
            item.setData(EVIDENCE_ROLE, ev.path)
            item.setData(FORMAT_ROLE, ev.format)
            item.setData(EVIDENCE_ID_ROLE, ev.id)
            self.evidence.addItem(item)
        self.evidence.blockSignals(False)
        self.panel.show_case(view.name, self.examiner)
        self.ct.timeline_file = None
        self.ct.exports.clear()
        self.ct.refresh()
        known_view.refresh(self)
        if load_evidence and self.evidence.count():
            selected = self.evidence.count() - 1
            if isinstance(source, list) and len(source) == 5 and not getattr(self, "_adding", False):
                for i in range(self.evidence.count()):
                    if self.evidence.item(i).data(EVIDENCE_ROLE) == source[0]:
                        selected = i
                        break
            preferred = getattr(self, "_adding_ad1", None)
            if preferred:
                for i in reversed(range(self.evidence.count())):
                    candidate = self.evidence.item(i)
                    if candidate.data(FORMAT_ROLE) == "ad1" and candidate.data(EVIDENCE_ROLE) == preferred:
                        selected = i
                        break
            chosen = self.evidence.item(selected)
            availability = path_availability(chosen.data(EVIDENCE_ROLE))
            if availability != "not_checked" or chosen.data(FORMAT_ROLE) == "ad1":
                self.evidence.blockSignals(True)
                self.evidence.setCurrentRow(selected)
                self.evidence.blockSignals(False)
                restore = ((source[1], source[2]) if isinstance(source, list) and len(source) == 5
                           and source[0] == chosen.data(EVIDENCE_ROLE) and not getattr(self, "_adding", False)
                           and (source[1] is None or type(source[1]) is int)
                           and type(source[2]) is int and 0 <= source[2] <= self.volume.maximum()
                           else None)
                if restore is None or chosen.data(FORMAT_ROLE) == "ad1":
                    self._evidence_changed(chosen, availability=availability)
                else:
                    self._evidence_changed(chosen, availability=availability, restore=restore)
            else:
                self.status.setText(tr("Location not checked · select the evidence to open it"))
            if self.session and isinstance(source, list) and len(source) == 5 and self.image == source[0]:
                snap = ("vss", source[4]) if source[4] is not None else source[3]
                if (pos := self.snapshot.findData(snap)) >= 0:
                    self.snapshot.setCurrentIndex(pos)
        self._update_actions()
        view_state.restore(self, state)
        if not load_evidence:
            self.tabs.setCurrentWidget(self.artifacts)
            help_text = tr("Saved results · select evidence to browse its files")
            if self.saved_scans:
                self.status.setText(tr("Last saved scan: {summary}").format(
                    summary=scan_history_view.summary(self.saved_scans[0], self.tz)))
                self.status.setToolTip(help_text)
            else:
                self.status.setText(help_text)
        elif getattr(self, "_adding_ad1", None):
            self.tabs.setCurrentWidget(self.artifacts)
        return True

    def show_evidence_locations(self) -> None:
        if self.case is None:
            return
        try:
            # The scan writer may hold an exclusive SQLite lock. Use the complete
            # registration list, including RAM and AD1, not the filtered Files panel.
            cached = self.scanning and self.scan_case == self.case.dir
            if not cached:
                self._locations = tuple(self.case.evidence())
            dialog = EvidenceLocations(self, list(self._locations), cached=cached)
        except ERRORS as exc:
            self._error(str(exc))
            return
        dialog.exec()
        dialog.deleteLater()

    def add_image_dialog(self) -> None:
        if self.case is None:
            return
        path = pick_open(self, tr("Add evidence image (read-only)"))
        if path:
            self.add_image(path)

    def _unpacked(self, path: str) -> str | None:
        """path itself, or for an archive (zip, gzip, ...) the image unpacked from it (T-048)."""
        from analizator.gui import unpack_flow
        from analizator.gui.unpack_model import archive_kind

        try:
            fmt = archive_kind(path)
        except OSError:
            return path  # the command that reads it reports the real error
        if fmt is None:
            return path
        if not unpack_flow.confirm(self, path, fmt):
            return None
        return unpack_flow.unpack(self, path)

    def add_image(self, path: str) -> bool:
        assert self.case is not None
        unpacked = self._unpacked(path)
        if unpacked is None:
            return False
        path = unpacked
        if (taken := self.memory.take_evidence(path)) is not None:
            return taken  # a memory dump: memory scan in the background (T-059h)
        try:
            kind = sniff(path)
        except OSError:
            kind = "unknown"  # the hash job reports the real error
        if kind in {"e01", "ex01"}:
            try:
                # The last registered version of this exact path is also the one used by the index.
                registered = next((e for e in reversed(self.case.evidence())
                                   if os.path.abspath(e.path) == os.path.abspath(path)), None)
            except ERRORS as exc:
                self._error(printable(str(exc)))
                return False
            if registered is not None and registered.format in {"e01", "ex01"}:
                return self._open_registered_ewf(registered)
        if kind == "encrypted-dmg" and path not in self.unlocks:
            if not self._ask_unlock(path, "Encrypted disk image: the password is needed to hash it."):
                return False
        job = (jobs.ad1_job(str(self.case.dir), path, self.examiner) if kind == "ad1" else
               jobs.hash_job(str(self.case.dir), path, self.examiner, self.unlocks.get(path)))
        if self.run(job) != 0:
            return False
        self._adding_ad1 = str(Path(path).resolve()) if kind == "ad1" else None
        self._adding = True
        try:
            return self.open_case(str(self.case.dir))
        finally:
            self._adding = False
            self._adding_ad1 = None

    def _open_registered_ewf(self, evidence: Evidence) -> bool:
        case = self.case
        assert case is not None
        if not evidence.sha256:
            self._error(tr("This registered image has no saved SHA-256. Verify the evidence before reusing it."))
            return False
        session: Session | None = None
        try:
            session = self._open_session(evidence.path)
            initial = stamp(session.img, evidence.path)
            if len(session.partitions) > 1:
                current = self.target()
                active = current.partition if current and current.image == evidence.path else None
                dialog = PartitionDialog(self, Path(evidence.path).name, session.partitions, active)
                try:
                    partition = dialog.partition() if dialog.exec() else None
                finally:
                    dialog.deleteLater()
                if partition is None:
                    return False
            else:
                partition = session.partitions[0].index if session.partitions else None
            if self.case is not case:
                return False
            results = Results(case.dir)
            cached = False
            with suppress(*ERRORS):
                cached = results.get(evidence.sha256, "verified", initial) is True
            if not cached:
                prompt = tr("The saved verification does not cover the current image files. "
                            "Compare the logical disk SHA-256 with the case before opening?")
                if not ask_yes(self, tr("Verify image"), prompt):
                    return False
                image = session.img
                computed = run_open(self, tr("Verify image"), lambda: media_digests(image), self._log)
                if computed.sha256 != evidence.sha256:
                    self._error(tr("This image no longer matches the case SHA-256. No partition was opened."))
                    return False
            if self.case is not case:
                return False
            if stamp(session.img, evidence.path) != initial:
                self._error(tr("Image files changed during partition selection. No partition was opened."))
                return False
            if not cached:
                with suppress(*ERRORS):
                    results.put(evidence.sha256, "verified", initial, True)
            for row in range(self.evidence.count()):
                item = self.evidence.item(row)
                if item.data(EVIDENCE_ID_ROLE) == evidence.id:
                    self.evidence.blockSignals(True)
                    self.evidence.setCurrentRow(row)
                    self.evidence.blockSignals(False)
                    break
            opened, session = session, None  # load_image takes ownership
            self.load_image(evidence.path, prepared=opened, partition=partition)
            if self.session is opened and opened.fs is not None:
                self.tabs.setCurrentWidget(self.files)
                return True
            return False
        except OpenCancelled as exc:
            self.status.setText(str(exc))
            return False
        except ERRORS as exc:
            self._error(printable(str(exc)))
            return False
        finally:
            if session is not None:
                session.close()

    def open_wizard(self) -> bool:
        """Step-by-step case, evidence, unlock, partition, time zone and scan (gui/wizard.py)."""
        from analizator.gui.wizard import OpenWizard
        from analizator.gui.wizard_run import execute

        wiz = OpenWizard(self, self.examiner, self.tz)
        accepted = wiz.exec()
        for line in wiz.timings:
            self._log(line)
        return bool(accepted) and execute(self, wiz.plan)

    def set_examiner(self) -> None:
        name = ask_text(self, tr("Examiner"), tr("Name recorded in the audit log:"), self.examiner)
        if name and name.strip():
            self.examiner = name.strip()
            if self.case:
                self.panel.show_case(self.case.name, self.examiner)

    def refresh_artifacts(self) -> None:
        try:
            self.artifacts.set_rows(self.case.artifacts(self.tz) if self.case else [])
        except ERRORS as exc:
            self.artifacts.set_rows([])
            self._error(str(exc))
        self.ct.dashboard.refresh(self.artifacts.all_rows)
        self.ct.alerts.refresh(self.artifacts.all_rows)
        self.ct.file_types.refresh(self.artifacts.all_rows)
        title = tr("File type discrepancies")
        if count := len(self.ct.file_types.all_rows):
            title += f" ({count})"
        self.tabs.setTabText(self.tabs.indexOf(self.ct.file_types), title)
        self.vm_history.refresh(self.case.dir if self.case else None, self.tz)
        index = self.tabs.indexOf(self.ct.alerts)
        count = len(self.ct.alerts.all_rows)
        self.tabs.setTabText(index, f"ALERTS ({count})" if count else "ALERTS")
        self.mail.refresh()
        self.memory.refresh()
        self.documents.refresh_detections()

    def show_file(self, path: str) -> bool:
        """Selects path in the Files tab (with its safe preview); False when the opened volume lacks it."""
        if not path or not self.files.reveal(path):
            return False
        self.tabs.setCurrentWidget(self.files)
        return True

    def open_row(self, table: FilterTable, row: dict, key: str, *, preview: bool = True) -> None:
        """Double click: the Path cell previews the file in a new window (a directory: selects it in Files);
        any other cell (or a missing file) shows its full text."""
        module, kind = row.get("module"), row.get("kind")
        path = str(row.get("path", ""))
        safe_preview = (preview and (module, kind) != ("windows.evtx", "evtx_event")
                        and module not in ("detect.external", "detect.evtx_rules"))
        if safe_preview and key == "path" and (self.files.open_window(path) or self.show_file(path)):
            return
        origin = None
        if self.case and module and type(row.get("id")) is int:
            try:
                origin = self.case.artifact_origin(row["id"])
            except ERRORS as exc:
                self._log(printable(f"Artifact provenance: {exc}"))
        show = (lambda: self.show_file(path)) if safe_preview and path and self.session else None
        table.show_text(row, key, show, source=origin)

    # -- image --------------------------------------------------------------------------------
    def _saved_disk_item(self) -> QListWidgetItem | None:
        if self.case is None:
            return None
        current = self.evidence.currentItem()
        if current is not None:
            return current if current.data(FORMAT_ROLE) != "ad1" else None
        disks = [self.evidence.item(i) for i in range(self.evidence.count())
                 if self.evidence.item(i).data(FORMAT_ROLE) != "ad1"]
        if self.deferred_source is not None:
            return next((row for row in reversed(disks) if row.data(EVIDENCE_ROLE) == self.deferred_source[0]), None)
        return disks[0] if len(disks) == 1 else None

    def open_saved_evidence(self) -> bool:
        if self.scanning or (item := self._saved_disk_item()) is None:
            return False
        path, case = item.data(EVIDENCE_ROLE), self.case
        # Select the registered row but open it exactly once, including after a failed attempt.
        blocked = self.evidence.blockSignals(True)
        try:
            self.evidence.setCurrentItem(item)
        finally:
            self.evidence.blockSignals(blocked)
        self._evidence_changed(item)
        return (self.case is case and self.image == path and self.session is not None
                and self.files.session is self.session and self.target() is not None)

    @staticmethod
    def _matches_saved_scope(target: jobs.Target, scope: list) -> bool:
        part_matches = target.partition == scope[1] or target.partition is None and scope[1] == 0
        return part_matches and (target.volume, target.snapshot, target.shadow) == tuple(scope[2:])

    def _evidence_changed(self, item: QListWidgetItem | None, _prev: QListWidgetItem | None = None,
                          *, availability: str | None = None, restore: tuple[int | None, int] | None = None) -> None:
        if item is None:
            return
        path = item.data(EVIDENCE_ROLE)
        state = availability if availability is not None else path_availability(path)
        missing = state == "unavailable"
        text = item.data(LABEL_ROLE)
        item.setText(f"{text} · {location_status(state)}" if missing else text)
        if item.data(FORMAT_ROLE) != "ad1" and not missing:
            deferred = self.deferred_source if self.deferred_source and self.deferred_source[0] == path else None
            if deferred:
                part, volume = deferred[1:3]
                if (part is None or type(part) is int) and type(volume) is int and 0 <= volume <= self.volume.maximum():
                    restore = part, volume
                if self.case is not None:
                    self._case_keys(self.case)
            self._restoring_saved_disk = deferred is not None
            try:
                if restore is None:
                    self.load_image(path)
                else:
                    self.load_image(path, restore=restore)
                if self.session is not None and self.image == path and self.files.session is self.session:
                    if deferred:
                        snap = ("vss", deferred[4]) if deferred[4] is not None else deferred[3]
                        if snap is not None:
                            pos = next((i for i in range(self.snapshot.count()) if self.snapshot.itemData(i) == snap), -1)
                            if pos >= 0:
                                self.snapshot.setCurrentIndex(pos)
                        target = self.target()
                        if (target is None or self.files.session is not self.session
                                or not self._matches_saved_scope(target, deferred)):
                            self.files.clear()
                            blocked = self.parts.blockSignals(True)
                            self.parts.setCurrentIndex(-1)
                            self.parts.blockSignals(blocked)
                            self.status.setText(tr("Saved volume or snapshot unavailable. Select it before scanning."))
                            self._update_actions()
                            return
                        if self.case:
                            view_state.remember_disk(self, target)
                    self.deferred_source = None
            finally:
                self._restoring_saved_disk = False
            return
        # Missing and logical evidence have no active disk target. Saved records are still available.
        self.documents.reset()
        if self.session:
            self.session.close()
        self.session = None
        self.image = None
        self.files.clear()
        self.mail.image_changed()
        self.parts.clear()
        self._update_actions()
        self.tabs.setCurrentWidget(self.artifacts)
        self.status.setText(tr("Image offline · open Case index") if missing else "AD1 · " + tr("Artifacts"))

    def browse_image(self) -> None:
        path = pick_open(self, tr("Browse image (read-only, nothing is recorded)"))
        if not path or not (path := self._unpacked(path) or ""):
            return
        try:
            kind = sniff(path)
            if kind in ("ad1", "logical"):
                if kind == "ad1":
                    from analizator.gui.ad1_view import browse
                else:
                    from analizator.gui.logical_ewf_view import browse

                browse(self, path, self._log)
                return
        except OpenCancelled:
            return
        except ERRORS as exc:
            self._error(printable(str(exc)))
            return
        if self.memory.take_evidence(path) is None:
            self.load_image(path)

    def load_image(self, path: str, *, prepared: Session | None = None, partition: int | None = None,
                   restore: tuple[int | None, int] | None = None) -> None:
        self._session_recovery.clear()
        self.documents.reset()
        if self.session:
            self.session.close()
            self.session = None
        self.files.clear()
        self.mail.image_changed()
        self.parts.blockSignals(True)
        self.parts.clear()
        try:
            self.session = prepared if prepared is not None else self._open_session(path)
        except ERRORS as exc:
            self.parts.blockSignals(False)
            self.image = None
            self._update_actions()
            if isinstance(exc, OpenCancelled):
                self.status.setText(str(exc))
            else:
                self.memory.open_failed(path, str(exc))
            return
        self.image = path
        self.ct.dates.set_reference(*self.session.reference())
        largest, best = -1, 0
        for i, p in enumerate(self.session.partitions):
            self.parts.addItem(partition_label(p), p.index)
            self.parts.setItemData(i, evidence_tooltip(printable(p.type_id)), Qt.ItemDataRole.ToolTipRole)
            if p.length > largest:
                largest, best = p.length, i
        if not self.session.partitions:
            self.parts.addItem(tr("whole image"), None)
        if prepared is not None:
            best = self.parts.findData(partition)
            self.volume.blockSignals(True)
            self.volume.setValue(0)
            self.volume.blockSignals(False)
        elif self.planned_source and path == self.planned_source[0]:
            best = self.parts.findData(self.planned_source[1])
            self.volume.blockSignals(True)
            self.volume.setValue(self.planned_source[2])
            self.volume.blockSignals(False)
        elif restore is not None:
            saved_part = None if not self.session.partitions and restore[0] == 0 else restore[0]
            best = self.parts.findData(saved_part)
            self.volume.blockSignals(True)
            self.volume.setValue(restore[1])
            self.volume.blockSignals(False)
        self.parts.setCurrentIndex(best)
        self.parts.blockSignals(False)
        self._update_actions()
        if best >= 0:
            self._partition_changed()
        elif restore is not None:
            self.status.setText(tr("Saved volume or snapshot unavailable. Select it before scanning."))

    def _ask_unlock(self, path: str, reason: str) -> bool:
        unlock = ask_unlock(self, path, reason)
        if unlock is None:
            return False
        self.unlocks[path] = unlock
        return True

    def _open_session(self, path: str) -> Session:
        """Session for path; asks for a password while the image or volume says it is locked."""
        while True:
            unlock = self.unlocks.get(path)
            try:
                tz = self.tz
                pair, key_id = (unlock.pair(), unlock.key_id) if unlock else (None, None)
                return run_open(self, tr("Image and partition table"),
                                partial(Session, path, tz, pair, key_id=key_id), self._log, Session.close)
            except ERRORS as exc:
                if not is_locked_error(str(exc)) or not self._ask_unlock(path, printable(str(exc))):
                    raise

    def target(self) -> jobs.Target | None:
        if self.image is None or self.parts.currentIndex() < 0:
            return None
        view = self.snapshot.currentData()
        shadow = view[1] if isinstance(view, tuple) else None
        index = self.parts.currentData()
        unlock = self._session_recovery.get(index) or self._planned_unlock(self.image, index)
        return jobs.Target(self.image, index, self.volume.value(), unlock, None if shadow is not None else view, shadow)

    def _planned_unlock(self, path: str, index: int | None) -> jobs.Unlock | None:
        unlock = self.unlocks.get(path)
        # Recovery input staged by the wizard is never tried on a neighbouring partition.
        if unlock and unlock.kind == "recovery" and (
                self.planned_source is None or self.planned_source[:2] != (path, index)):
            return None
        return unlock

    def _partition_changed(self, _index: int = 0) -> None:
        self.panel.show_snapshots([])
        if self._reopen() and self.session is not None and self.session.fs_type in ("apfs", "ntfs"):
            try:
                session, volume = self.session, self.volume.value()
                snapshots = run_open(self, tr("Loading snapshots"), lambda: session.snapshots(volume), self._log)
                self.panel.show_snapshots(snapshots)
            except ERRORS as exc:
                self._log(printable(f"snapshots: {exc}"))

    def _snapshot_changed(self, _index: int = 0) -> None:
        self._reopen()

    def _reopen(self) -> bool:
        if not self.session or self.parts.count() == 0:
            return False
        self.documents.reset()
        self.actions_by_name["interesting"].setEnabled(False)
        self.files.clear()
        self.mail.view.reset()
        try:
            fs_type = self._open_partition()
            try:
                self.session.catalog = Volume.current(self.case, self.session, self.target())
            except ERRORS as exc:
                self._log(f"Index: {exc}")
            known_view.refresh(self, repopulate=False)
            snapshot_label = self.snapshot.currentText() if self.snapshot.currentData() else ""
            self.files.show_root(self.session, volume=self.volume.value(), snapshot=snapshot_label)
            if self.session.catalog:
                try:
                    self.documents.restore_hits(self.session.catalog)
                except view_state.ERRORS as exc:
                    self._log(f"Index: {exc}")
            self.actions_by_name["interesting"].setEnabled(True)
        except ERRORS as exc:
            self.status.setText(printable(f"{self.image}: {exc}"))
            if not isinstance(exc, OpenCancelled):
                self.memory.open_failed(self.image or "", str(exc))
            self._update_actions()
            return False
        if not self._restoring_saved_disk and self.case and (target := self.target()) and any(
            self.evidence.item(i).data(EVIDENCE_ROLE) == target.image for i in range(self.evidence.count())
        ):
            view_state.remember_disk(self, target)
            self.deferred_source = None
        self._update_actions()
        snap = self.snapshot.currentData()
        self.status.setText(f"{printable(self.session.img.info().path)} | {fs_type}"
                            + (printable(f" | {self.snapshot.currentText()}") if snap else "")
                            + (f" | {tr('known files hidden')}: {len(self.files.hidden)}" if self.files.hidden else ""))
        return True

    def _bitlocker_scope(self, case: CaseView | None, path: str, session: Session,
                         index: int | None) -> case_credentials.Scope | None:
        if case is None:
            return None
        try:
            actual, info = run_open(self, tr("Reading BitLocker metadata"),
                                    lambda: session.bitlocker_metadata(index), self._log)
            return case_credentials.scope(case, path, session.img, actual, info)
        except ERRORS:
            return None

    def _case_keys(self, case: CaseView, *, saving: bool = False, explicit: bool = False) -> CaseKeyFile | None:
        if self.key_file is not None and self.key_file.directory == case.dir.resolve():
            return self.key_file
        if not (saving or explicit):
            if self._key_file_prompted or not os.path.lexists(case.dir / KEY_FILE_NAME):
                return None
            self._key_file_prompted = True
        key_file = open_case_keys(self, case.dir, allow_create=saving)
        if self.case is case and key_file is not None:
            self.key_file = key_file
            self._key_file_prompted = True
            return key_file
        return None

    def _remember_recovery(self, case: CaseView | None, path: str, session: Session, index: int | None,
                           unlock: jobs.Unlock, previous_scope: case_credentials.Scope | None) -> None:
        if (case is None or self.case is not case or self.session is not session or session.partition_index is None
                or unlock.from_keyfile):
            return
        info = getattr(session.fs, "bitlocker", None)
        if not isinstance(info, dict):
            return
        scope = case_credentials.scope(case, path, session.img, session.partition_index, info)
        # Before and after opening must be the same registered evidence/volume/protectors.
        if scope is None or scope != previous_scope or (key := case_credentials.confirmed(scope, unlock, info)) is None:
            return
        if not ask_yes(self, tr("Remember BitLocker recovery key"), tr("CASE_KEYS_REMEMBER")):
            return
        store = self._case_keys(case, saving=True)
        if (store is None or self.case is not case or self.session is not session or
                case_credentials.scope(case, path, session.img, session.partition_index, info) != scope):
            return
        if not case_credentials.save(store, scope, key):
            self._error(tr("Could not save the file. The recovery key is available in this session only."))

    def forget_recovery_key(self) -> None:
        case, session, path = self.case, self.session, self.image
        if case is None or session is None or path is None:
            self._error(tr("Select the BitLocker partition to forget its saved key."))
            return
        scope = self._bitlocker_scope(case, path, session, self.parts.currentData())
        if scope is None or self.case is not case or self.session is not session:
            self._error(tr("No matching BitLocker volume in this case."))
            return
        if ask_yes(self, tr("Forget saved BitLocker key..."), tr("CASE_KEYS_FORGET")):
            store = self._case_keys(case, explicit=True)
            if store is None or not case_credentials.forget(store, scope):
                self._error(tr("No saved key was removed."))
            else:
                message(self, tr("Saved key removed. The current view stays open until you close it."), warning=False)

    def _open_partition(self) -> str:
        assert self.session is not None and self.image is not None
        case, session, path = self.case, self.session, self.image
        index, volume, snap = self.parts.currentData(), self.volume.value(), self.snapshot.currentData()
        cached = self._session_recovery.get(index)
        unlock = cached or self._planned_unlock(path, index)
        tried_keyfile = False
        previous_scope = None
        while True:
            try:
                session.unlock = unlock.pair() if unlock else None
                session.key_id = unlock.key_id if unlock else None
                if (previous_scope is None and unlock and unlock.kind == "recovery" and not unlock.from_keyfile
                        and not cached and case):
                    previous_scope = self._bitlocker_scope(case, path, session, index)
                fs_type = run_open(self, tr("Opening partition"),
                                   partial(session.open_partition, index, volume, snap, prefetch_root=True), self._log)
            except ERRORS as exc:
                why = str(exc)
                if not is_locked_error(why):
                    raise
                if (not tried_keyfile and case
                        and (self.key_file is not None or "BitLocker volume is locked" in why)):
                    tried_keyfile = True
                    previous_scope = self._bitlocker_scope(case, path, session, index)
                    if previous_scope is not None:
                        store = self._case_keys(case)
                        if (store is not None and self.case is case and self.session is session
                                and (saved := case_credentials.load(store, previous_scope)) is not None
                                and previous_scope.attachment == stamp(session.img, path)):
                            unlock = saved
                            continue
                self._session_recovery.pop(index, None)
                cached = None
                if not self._ask_unlock(path, printable(why)):
                    raise
                unlock = self.unlocks.get(path)
                if unlock and unlock.kind == "recovery":
                    del self.unlocks[path]  # never carry a recovery key to another partition
                continue
            if unlock and unlock.kind == "recovery":
                self._session_recovery[index] = unlock
                if not cached:
                    self._remember_recovery(case, path, session, index, unlock, previous_scope)
            return fs_type

    # -- jobs ---------------------------------------------------------------------------------
    def run(self, job: jobs.Job) -> int:
        self._log("$ analizator " + shlex.join(job.args))
        self._job_depth += 1
        try:
            code, output = runner.run_job(self, job)
        finally:
            self._job_depth -= 1
        for line in output:
            if not line.startswith("progress: "):
                self._log(line)
        self._log(f"exit {code}\n")
        return code

    def _log(self, text: str) -> None:
        self.log.appendPlainText(printable(text).replace("\\u000a", "\n"))

    def rescan(self) -> None:
        if self.case is None or self.scanning:
            return
        if self.tabs.currentWidget() is self.memory.view:
            self.memory.rescan()
        elif self.session is not None or self._saved_disk_item() is not None:
            self.scan(rescan=True)
        elif not self.evidence.count():
            self.memory.rescan()

    def _scan_layout(self) -> Scope | None:
        session = self.files.session
        probe = getattr(session, "scan_scope", None)
        if probe is None or session is not getattr(self, "session", session):
            return None
        try:
            return run_open(self, tr("Checking the selected volume"), probe, self._log)
        except OpenCancelled:
            raise
        except ERRORS as exc:
            self._log(f"Scan layout: {exc}")
            return None

    def _review_scan_settings(self, dlg: ScanDialog, *, resume: ScanOptions | None = None,
                              accepted: bool = False, scope_loaded: bool = False,
                              scope: Scope | None = None) -> ScanOptions | None:
        from analizator.gui import scan_scope

        # Do not let a modal dialog or a probe silently change the target of an approved scan.
        case, target, session = self.case, self.target(), self.files.session
        probed = scope_loaded
        while accepted or dlg.exec():
            accepted = False
            options = dlg.current_options()
            if self.case is not case or self.target() != target or self.files.session is not session or self.scanning:
                return None
            if (resume and set(options.disabled) == set(resume.disabled)
                    and (options.hashdb, options.yara, options.clamav, options.preliminary, options.hashdb_last)
                    == (resume.hashdb, resume.yara, resume.clamav, resume.preliminary, resume.hashdb_last)):
                return resume
            if not probed:
                try:
                    scope = MainWindow._scan_layout(self)
                except OpenCancelled:
                    return None
                probed = True
            if self.case is not case or self.target() != target or self.files.session is not session or self.scanning:
                return None
            reviewed = scan_scope.review(self, scope, options)
            if self.case is not case or self.target() != target or self.files.session is not session or self.scanning:
                return None
            if reviewed is not None:
                return reviewed
        return None

    def acquired_scan_options(self, options: ScanOptions) -> ScanOptions | None:
        dlg = ScanDialog(self, self.image or "")
        try:
            case, target, session = self.case, self.target(), self.files.session
            try:
                scope = self._scan_layout()
            except OpenCancelled:
                return None
            if self.case is not case or self.target() != target or self.files.session is not session or self.scanning:
                return None
            dlg.restore_options(options)
            dlg.configure_scope(scope)
            dlg.previous_options.hide()
            return self._review_scan_settings(dlg, accepted=True, scope_loaded=True, scope=scope)
        finally:
            dlg.deleteLater()

    def scan(self, *, rescan: bool = False) -> None:
        target = self.target()
        if self.case is None or self.scanning:
            return
        if target is None or getattr(self, "session", self.files.session) is not self.files.session:
            if not self.open_saved_evidence() or (target := self.target()) is None:
                return
        case, session = self.case, self.files.session
        dlg = ScanDialog(self, f"{target.image} partition {target.partition} volume {target.volume}")
        try:
            if rescan:
                dlg.setWindowTitle(tr("Rescan"))
            key = settings_key(self.case.dir, target)
            unfinished = ScanOptions.load(key) if not rescan else None
            options = unfinished or ScanOptions.load(settings_key(self.case.dir, target, finished=True))
            try:
                scope = MainWindow._scan_layout(self)
            except OpenCancelled:
                return
            if self.case is not case or self.target() != target or self.files.session is not session or self.scanning:
                return
            if options is not None:
                dlg.restore_options(options)
            dlg.configure_scope(scope, preserve=options is not None)
            reviewed = MainWindow._review_scan_settings(self, dlg, resume=unfinished, scope_loaded=True, scope=scope)
        finally:
            dlg.deleteLater()
        if reviewed is None:
            return
        if rescan and not ask_yes(self, tr("Rescan"), tr("RESCAN_CONFIRM").format(path=target.image)):
            return
        if self.case is not case or self.target() != target or self.files.session is not session or self.scanning:
            return
        extra = {"supplement": True} if reviewed.supplement else {}
        if scope is not None:
            extra = {**extra, "detector_scope": scope}
        self.run_scan(list(reviewed.disabled), reviewed.hashdb, reviewed.yara, reviewed.clamav,
                      rescan=rescan, preliminary=reviewed.preliminary,
                      **({"hashdb_last": True} if reviewed.hashdb_last else {}), **extra)

    @property
    def scanning(self) -> bool:
        return getattr(self, "scan_job", None) is not None and self.scan_job.running  # type: ignore[union-attr]

    def _followup_target(self) -> jobs.Target | None:
        if self.session is not None and self.files.session is self.session:
            return self.target()
        saved = self._saved_disk_item()
        scope = self.deferred_source
        if saved is not None and scope is not None and saved.data(EVIDENCE_ROLE) == scope[0]:
            return jobs.Target(scope[0], scope[1], scope[2], snapshot=scope[3], shadow=scope[4])
        return None

    @staticmethod
    def _deep_ready(runs: tuple[case_scans.ScanRun, ...], target: jobs.Target) -> bool:
        scope = [target.image, target.partition or 0, target.volume, target.snapshot, target.shadow]
        # A finalized run may report coverage warnings. A paused or cancelled
        # run has no scan_done, so cannot qualify or inherit an older completion.
        return any(run.detectors and run.disk_source() == scope for run in runs)

    def refresh_scan_followups(self) -> None:
        if not self.scanning and self.case is not None:
            self._followup_scans, _ = case_scans.read(self.case.dir, latest_only=True, ignore_supplements=True)
        self._update_actions()

    def run_known_files(self) -> None:
        if self.case is None or self.scanning:
            return
        target = self.target()
        if target is None or self.files.session is not self.session:
            if not self.open_saved_evidence() or (target := self.target()) is None:
                return
        pending = KnownPass.ready(self.case.dir, target)
        if pending is None:
            self._error(tr("NSRL_KNOWN_NEEDS_FIRST"))
            return
        options = pending.options
        self.run_scan(list(options.disabled), options.hashdb, options.yara, options.clamav,
                      preliminary=options.preliminary, known_pass=pending)

    def deep_search(self) -> None:
        if self.case is None or self.scanning:
            return
        target = self.target()
        if target is None or self.files.session is not self.session:
            if not self.open_saved_evidence() or (target := self.target()) is None:
                return
        case, session = self.case, self.files.session
        runs, verified = case_scans.read(case.dir, latest_only=True, ignore_supplements=True)
        if (not verified or KnownPass.ready(case.dir, target) is not None
                or not MainWindow._deep_ready(runs, target)):
            self._error(tr("DEEP_SEARCH_NEEDS_STANDARD"))
            return
        if not ask_yes(self, tr("Stage 4: DEEP SEARCH…"), tr("DEEP_SEARCH_CONFIRM"), default_no=True):
            return
        if self.case is case and self.files.session is session and self.target() == target and not self.scanning:
            self.run_background(jobs.deep_search_job(str(case.dir), target, self.examiner, self.tz))

    def run_scan(self, disabled: list[str], hashdb: str | None = None, yara: str | None = None,
                 clamav: str | None = None, then: Callable[[int], object] | None = None,
                 *, rescan: bool = False, preliminary: bool = False, supplement: bool = False,
                 hashdb_last: bool = False,
                 detector_scope: Scope | None = None, known_pass: KnownPass | None = None) -> int:
        """Starts the scan in the background (T-050): the disk stays browsable while it runs.

        Returns 0 once started (or the exit code when it ended at once); then(code) runs at its end.
        """
        target = self.target()
        assert self.case is not None and target is not None
        if self.scanning:
            self._error(tr("A scan is already running. Wait for it or cancel it first."))
            return 1
        from analizator.scan_priority import review_key

        clamav_token = secrets.token_hex(16) if clamav and known_pass is None else None
        try:
            # A follow-up uses only detector switches, never the first run's bases
            # or Rescan even if the primary run was explicitly restarted.
            if supplement and (hashdb or yara or clamav or preliminary or rescan or hashdb_last):
                raise ValueError("a supplementary scan runs only the unselected detectors")
            job = jobs.scan_job(str(self.case.dir), target, disabled, self.examiner, hashdb, yara, self.tz, clamav,
                                rescan=rescan, clamav_preflight=clamav_token, preliminary=preliminary,
                                hashdb_last=hashdb_last,
                                clamav_skipped=bool(known_pass and known_pass.clamav_skipped))
        except ValueError as exc:
            self._error(str(exc))
            return 1
        if supplement:
            job = replace(job, title=f"{tr('Supplementary scan')} {Path(target.image).name}",
                          args=(*job.args, "--gui-supplement"))
        if known_pass is not None:
            job = replace(job, title=f"{tr('Stage 3: Scan known files (NSRL)…').rstrip('…')} · {Path(target.image).name}",
                          args=(*job.args, "--gui-nsrl-resume", known_pass.token))
        elif hashdb and not hashdb_last and not supplement:
            job = replace(job, args=(*job.args, "--gui-nsrl-review"))
        active_job = job
        case = self.case
        session = self.files.session
        scan_case = case.dir
        key = settings_key(scan_case, target)
        last_key = settings_key(scan_case, target, finished=True)
        options = ScanOptions(tuple(disabled), hashdb, yara, clamav, preliminary, supplement, hashdb_last)
        options.remember(key)

        def same_scope() -> bool:
            return self.case is case and self.files.session is session and self.target() == target

        def offer_deep(code: int, bg: BackgroundJob | None) -> None:
            if (hashdb and not hashdb_last and not supplement and not code and bg is not None
                    and same_scope() and not self.scanning and scan_supplement.finalized(bg.output)):
                self.deep_search()

        def complete(code: int) -> None:
            bg = getattr(self, "scan_job", None)
            if (not code and bg is not None and bg.job is active_job and "--gui-nsrl-review" in active_job.args
                    and (token := review_key(bg.output)) is not None):
                skipped = "--gui-clamav-skipped" in active_job.args
                pending = KnownPass(token, replace(options, clamav=None) if skipped else options, skipped)
                pending.remember(scan_case, target)
                if not same_scope() or self.scanning:
                    return
                if ask_yes(self, tr("First NSRL pass saved"), tr("NSRL_REVIEW_LLM"), default_no=True):
                    if same_scope() and not self.scanning:
                        self.assistant_dialog()
                if (same_scope() and not self.scanning and self.scan_job is bg
                        and ask_yes(self, tr("Stage 3: Scan known files (NSRL)…"),
                                    tr("NSRL_KNOWN_OFFER"), default_no=True)
                        and same_scope() and not self.scanning and self.scan_job is bg
                        and KnownPass.load(scan_case, target) == pending):
                    next_opts = pending.options
                    self.run_scan(list(next_opts.disabled), next_opts.hashdb, next_opts.yara, next_opts.clamav,
                                  then=then, preliminary=next_opts.preliminary,
                                  detector_scope=detector_scope, known_pass=pending)
                return
            if (not supplement and not code and bg is not None and bg.job is active_job
                    and scan_supplement.finalized(bg.output)):
                pending = known_pass or KnownPass.load(scan_case, target)
                if pending is not None:
                    pending.forget(scan_case, target)
            if code == 0:
                if not supplement:
                    options.remember(last_key)
                options.forget(key)
            bg = getattr(self, "scan_job", None)
            if (not supplement and not code and disabled and session is not None
                    and bg is not None and bg.job is active_job and same_scope() and not self.scanning
                    and scan_supplement.completed(bg.output)):
                missing = scan_supplement.missing(options.disabled, detector_scope)
                if (missing and scan_supplement.ask(self, missing)
                        and self.scan_job is bg and same_scope() and not self.scanning):
                    called = False

                    def after_supplement(result: int) -> None:
                        nonlocal called
                        if not called:
                            called = True
                            if then and same_scope():
                                then(result)
                            offer_deep(0, bg)

                    result = self.run_scan(scan_supplement.complement(missing), then=after_supplement, supplement=True)
                    if result:
                        # Some startup errors are returned without a completion callback.
                        after_supplement(result)
                    return
            vol = getattr(self.files.session, "catalog", None)
            if (not code and vol and vol.directory == scan_case and same_scope()
                    and not vol.ready() and not self.documents.task):
                self.documents.start(None)
            if then and same_scope():
                then(code)
            if bg is not None and bg.job is active_job:
                offer_deep(code, bg)

        def retry_without_clamav(bg: BackgroundJob, code: int) -> bool:
            nonlocal active_job
            if "--gui-nsrl-resume" in bg.job.args:
                return False  # Changed engine inputs must not continue a reviewed checkpoint.
            marker = "clamav-preflight-failed: " + json.dumps(clamav_token)
            if code <= 0 or clamav_token is None or bg.output.count(marker) != 1:
                return False
            if not same_scope():
                return False
            try:
                fallback = jobs.scan_job(str(scan_case), target, disabled, self.examiner, hashdb, yara, self.tz,
                                         rescan=rescan, clamav_skipped=True, preliminary=preliminary,
                                         hashdb_last=hashdb_last)
            except ValueError:
                return False  # no remaining detector: show the original failure, never run an empty scan
            detail = "\n".join(line for line in bg.output[-15:] if line != marker)[-1500:]
            self._error(tr("SCAN_WITHOUT_CLAMAV") + ("\n\n" + detail if detail else ""))
            if same_scope() and not self.scanning:
                if hashdb and not hashdb_last:
                    fallback = replace(fallback, args=(*fallback.args, "--gui-nsrl-review"))
                active_job = fallback
                self.run_background(fallback, complete)
            elif then:
                then(code)
            return True

        if clamav_token:
            return self.run_background(job, complete, intercept=retry_without_clamav)
        return self.run_background(job, complete)

    def show_index(self) -> None:
        if self.case:
            dialog = IndexView(self)
            dialog.exec()
            dialog.deleteLater()

    def export_artifact(self) -> None:
        row = self.artifacts.selected()
        if self.case is None or row is None:
            self._error(tr("Select an artifact first."))
            return
        out = pick_save(self, tr("Export JSON"), "JSON (*.json)", f"artifact-{row['id']}.json")
        if out:
            self.run(jobs.artifact_job(str(self.case.dir), row["id"], out, self.examiner))

    def _vm_open_target(self) -> jobs.Target | None:
        target = self.target()
        if (self.session is None or self.session.fs is None or self.files.session is not self.session
                or target is None or (target.partition is not None
                                      and self.session.partition_index != target.partition)):
            return None
        if target.partition is None:
            from dataclasses import replace

            return replace(target, partition=self.session.partition_index)
        return target

    def _vm_target(self) -> jobs.Target | None:
        target = self._vm_open_target()
        if target is None:
            self._error("Otwórz właściwy obraz i partycję przed analizą w VM.")
        return target

    def show_file_scan_history(self, path: str) -> None:
        from analizator.gui.file_history_dialog import show

        if self.case is not None and (target := self._vm_open_target()) is not None:
            show(self, self.case.dir, target, path)

    def inspect_image_archive_documents(self, path: str) -> None:
        self.inspect_image_vm(path, documents=True)

    def inspect_image_vm(self, path: str, *, documents: bool = False) -> None:
        if self.case is None:
            self._error("Otwórz sprawę, żeby zapisać historię analizy w VM.")
            return
        if target := self._vm_target():
            self._job_depth += 1
            try:
                vm_scan.inspect(self, self.case.dir, target, path, documents=documents)
            finally:
                self._job_depth -= 1
                self.vm_history.refresh(self.case.dir if self.case else None, self.tz)

    def inspect_image_vm_custom(self, path: str) -> None:
        if not self.files.analysis_ready():
            return
        target = self._vm_target()
        case, session = self.case, self.session
        if target is None or session is None:
            return
        fs = session.fs

        def current() -> bool:
            return (self.case is case and self.session is session and session.fs is fs
                    and self._vm_open_target() == target and self.files.analysis_ready())

        self._job_depth += 1
        try:
            vm_scan.inspect_custom(self, target, path, current=current)
        finally:
            self._job_depth -= 1

    def inspect_clamav_queue(self) -> None:
        if self.case is None:
            self._error("Otwórz sprawę, żeby odczytać kolejkę ClamAV.")
            return
        if target := self._vm_target():
            self._job_depth += 1
            try:
                vm_scan.queue(self, self.case.dir, target, self.artifacts.all_rows)
            finally:
                self._job_depth -= 1
                self.vm_history.refresh(self.case.dir if self.case else None, self.tz)

    def inspect_image_archive(self, path: str) -> None:
        if not self.finding_menus._is_pdf_archive(path):
            return
        target = self.target()
        if (self.session is None or self.session.fs is None or self.files.session is not self.session
                or target is None):
            self._error(tr("Open an image and select an archive in its file tree."))
            return
        if target.partition is not None and self.session.partition_index != target.partition:
            self._error(tr("The open partition does not match the selected archive."))
            return
        self._job_depth += 1
        try:
            archive_pdf.inspect_image(self, target, path)
        finally:
            self._job_depth -= 1

    def search_contents(self, text: str) -> None:
        target = self.target()
        if self.case is None or target is None:
            self._error(tr("Open a case and an image first."))
            return
        case = self.case
        vol = getattr(self.files.session, "catalog", None)
        job = jobs.search_job(str(case.dir), target, text, self.examiner)
        if vol and self.session:
            try:
                vol.check(self.session.img)
                saved = vol.results.get(vol.key, "query", text)
                if saved is not None:
                    ids, warnings = saved
                    by_id = {r["id"]: r for r in self.artifacts.all_rows if r["kind"] == "search_hit"}
                    if all(i in by_id for i in ids):
                        self.files.show_hits([by_id[i] for i in ids])
                        self.status.setText(f"{tr('Saved search')} · {len(ids)} · {tr('errors')} {warnings}")
                        return
            except view_state.ERRORS as exc:
                self._log(f"Index: {exc}")
        before = max((row["id"] for row in self.artifacts.all_rows), default=0)

        def finished(code: int) -> None:
            if code or self.case is not case or self.target() != target:
                return
            rows = [r for r in self.artifacts.all_rows if r["id"] > before and r["kind"] == "search_hit"]
            self.files.show_hits(rows)

        self.run_background(job, finished)

    def export_files(self) -> int:
        from analizator.gui.export_flow import export_selected

        return export_selected(self)

    def match_ad1(self) -> None:
        item = self.evidence.currentItem()
        if self.scanning or not self.case or item is None or item.data(FORMAT_ROLE) != "ad1":
            return
        database = pick_open(self, tr("Hash database (hashdb-import):"))
        if not database:
            return
        job = jobs.match_ad1_job(str(self.case.dir), item.data(EVIDENCE_ID_ROLE), database, self.examiner)
        if self.run(job) == 0:
            self.refresh_artifacts()
            self.tabs.setCurrentWidget(self.artifacts)

    def copy_file_sha256(self, path: str, identity: tuple[int, int]) -> None:
        session = self.session
        if session is None or session is not self.files.session or session.fs is None:
            self._error(tr("Open the volume with the selected file."))
            return
        from analizator.gui.file_hash_cache import SavedDigestIntegrityError, find

        backend, case, target = session.fs, self.case, self.target()

        def digest_for_selection() -> str:
            saved = find(case.dir, backend, target, path, identity) if case is not None and target is not None else None
            return saved if saved is not None else backend.file_sha256(path, identity)

        self._job_depth += 1
        try:
            digest = run_open(self, tr("Calculating file SHA-256…"), digest_for_selection, self._log)
        except OpenCancelled:
            return
        except SavedDigestIntegrityError:
            if self.case is case and self.session is session and self.target() == target:
                self._error(tr("SHA256_HISTORY_INTEGRITY").format(path=printable(path)))
            return
        except ERRORS:
            self._error(tr("Could not calculate SHA-256 for the selected file."))
            return
        finally:
            self._job_depth -= 1
        if (session is self.session and session is self.files.session and backend is session.fs
                and self.case is case and self.target() == target):
            QApplication.clipboard().setText(digest)
            self.statusBar().showMessage(tr("SHA-256 copied."), 5000)

    def hash_list(self, out: str | None = None) -> int:
        from analizator.gui.export_flow import hash_list

        return hash_list(self, out)

    def convert_image(self, out: str | None = None, whole: bool | None = None) -> int:
        from analizator.gui.export_flow import convert_image

        return convert_image(self, out, whole)

    def _apply_live_review(self) -> None:
        if self.case is None or self.scanning:
            return
        try:
            if list_reviews(self.case.dir):
                self.run(jobs.live_review_job(str(self.case.dir), self.examiner))
        except (*ERRORS, sqlite3.Error) as exc:
            self._error(str(exc))

    def export_marked(self) -> None:
        if not self.case:
            return
        if self.scanning:
            self._error(tr("Wait for the scan to finish before exporting marked artifacts."))
            return
        self._apply_live_review()
        out = pick_save(self, tr("Export marked artifacts"), "JSON (*.json)",
                        str(self.case.dir / "marked-artifacts.json"))
        if out:
            self.run(jobs.marked_export_job(str(self.case.dir), self.examiner, out))

    def review_hit(self, row: dict, *, allow_file: bool = True) -> None:
        case = self.case
        if case is None:
            return
        try:
            before = case.db_path.stat()
            key = row["review_key"]
            draft = next(iter(list_reviews(case.dir, key)), None)
            if draft is None:
                draft = Review(key, row["path"], row["kind"], "", False, False, self.examiner)
        except (*ERRORS, sqlite3.Error) as exc:
            self._error(str(exc))
            return
        target = self.scan_job.job.scan_target if self.scan_job is not None else None
        path = row["path"]

        def show_file() -> bool:
            return (self.case is case and self.target() == target
                    and (self.files.open_window(path) or self.show_file(path)))

        safe_path = (allow_file and self.scanning and target is not None and self.scan_case == case.dir
                     and self.target() == target and path.startswith("/") and not path.endswith("…")
                     and "\\u" not in path and row.get("module") not in
                     {"windows.evtx", "detect.evtx_rules", "detect.external"})
        binding = (case.dir, draft.key)
        if previous := self.review_windows.get(binding):
            previous.raise_()
            previous.activateWindow()
            return
        dialog = LiveReviewDialog(row, draft, self, show_file=show_file if safe_path else None)
        self.review_windows[binding] = dialog

        def finish(accepted: int) -> None:
            self.review_windows.pop(binding, None)
            dialog.deleteLater()
            if accepted != QDialog.DialogCode.Accepted:
                return
            result = dialog.result_draft()
            try:
                now = case.db_path.stat()
                if self.case is not case or (before.st_dev, before.st_ino) != (now.st_dev, now.st_ino):
                    raise ValueError(tr("The case changed. The note was not saved."))
                save_review(case.dir, result)
            except (*ERRORS, sqlite3.Error) as exc:
                self._error(str(exc))
                return
            flags = tuple(name for name, enabled in (("note", bool(result.note.strip())),
                                                     ("important", result.important), ("export", result.export))
                          if enabled)
            self.live_hits.marked(row, flags)
            if not self.scanning:
                self._apply_live_review()
                self.ct.refresh()

        dialog.finished.connect(finish)
        dialog.show()

    def review_drafts(self) -> None:
        if not self.case:
            return
        if not self.scanning:
            self._apply_live_review()
            self.ct.refresh()
        try:
            drafts = list_reviews(self.case.dir)
        except (*ERRORS, sqlite3.Error) as exc:
            self._error(str(exc))
            return
        dialog = QDialog(self)
        dialog.setWindowTitle(tr("Review drafts…"))
        dialog.resize(720, 340)
        box = QVBoxLayout(dialog)
        box.addWidget(label(tr("Drafts without a saved result are kept here, even after cancellation.")))
        listing = QListWidget(dialog)
        for draft in drafts:
            listing.addItem(printable(f"{draft.kind} · {draft.path}"))
        box.addWidget(listing)
        listing.itemDoubleClicked.connect(lambda item: self.review_hit(
            {"review_key": drafts[listing.row(item)].key, "path": drafts[listing.row(item)].path,
             "kind": drafts[listing.row(item)].kind, "detail": "{}"}, allow_file=False))
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(dialog.reject)
        box.addWidget(buttons)
        dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        dialog.show()

    def _close_pinned_scan_progress(self) -> None:
        if self._scan_progress_pinned:
            self._set_scan_progress_pinned(False)

    def show_scan_progress(self, *, focus_active: bool = False) -> None:
        can_pin = self.case_panel_action.isEnabled()
        if self._scan_progress_pinned and not can_pin:
            self._set_scan_progress_pinned(False)
        self.scan_progress.pin_btn.setEnabled(can_pin)
        if not self._scan_progress_pinned:
            self.scan_progress.open_window()
        else:
            self._set_case_panel(True)
            self.panel.scan_progress_area.show()
            self.scan_progress.show()
        if focus_active:
            self.scan_progress.select_running(self.scan_status.job)

    def _toggle_scan_progress_pin(self) -> None:
        self._set_scan_progress_pinned(not self._scan_progress_pinned)
        self.show_scan_progress()

    def _set_scan_progress_pinned(self, pinned: bool) -> None:
        progress, area = self.scan_progress, self.panel.scan_progress_area
        progress.hide()
        self._scan_progress_pinned = pinned
        if pinned:
            progress.setParent(area, Qt.WindowType.Widget)
            area.setWidget(progress)
        else:
            area.hide()
            area.takeWidget()
            progress.setParent(self, Qt.WindowType.Dialog)
            progress.resize(820, 620)
        progress.set_pinned(pinned)

    def show_interrupted(self, alerts: bool = False) -> None:
        if self.case is not None:
            browse_interrupted(self.case.dir, self, alerts=alerts)

    def _choose_scan_previews(self, *, closing: bool = False, retry: bool = False) -> bool | None:
        """True keeps previews, False explicitly discards them, None leaves everything alone."""
        box = QMessageBox(self)
        box.setWindowTitle(tr("Close Analizator" if closing else "Stop scan"))
        box.setText(tr("The scan stopped, but its previews could not be saved." if retry else
                       "Stop scanning and close Analizator?" if closing else "Stop scanning?"))
        box.setInformativeText(tr("You can keep or discard the unsaved artifact and alert previews from this "
                                  "scan. Saved results, notes and progress checkpoints are kept either way."))
        labels = (("Retry saving and close", "Discard previews and close") if retry else
                  ("Stop, keep previews and close", "Stop, discard previews and close") if closing else
                  ("Stop and keep previews", "Stop and discard previews"))
        keep = box.addButton(tr(labels[0]), QMessageBox.ButtonRole.AcceptRole)
        discard = box.addButton(tr(labels[1]), QMessageBox.ButtonRole.DestructiveRole)
        continued = box.addButton(tr("Don't close" if closing else "Continue scanning"),
                                  QMessageBox.ButtonRole.RejectRole)
        box.setDefaultButton(keep)
        box.setEscapeButton(continued)
        box.exec()
        choice = box.clickedButton()
        return True if choice is keep else False if choice is discard else None

    def cancel_background(self) -> None:
        bg = self.scan_job
        if bg is None or not bg.running:
            return
        if bg.job.args[:1] == ("scan",):
            keep = self._choose_scan_previews()
            if keep is None or self.scan_job is not bg or not bg.running:
                return
            bg.keep_previews = keep
        bg.cancel()

    def _retain_scan_previews(self, bg: BackgroundJob) -> int:
        assert self.scan_case is not None
        self.live_hits.flush()
        target = bg.job.scan_target
        title = bg.job.title
        if target is not None:
            target_parts = [target.image]
            if target.partition is not None:
                target_parts.append(f"{tr('Partition')} {target.partition}")
            if target.volume:
                target_parts.append(f"{tr('Volume')} {target.volume}")
            if target.snapshot is not None:
                target_parts.append(f"{tr('Snapshot')} {target.snapshot}")
            if target.shadow is not None:
                target_parts.append(f"VSS {target.shadow}")
            title = " · ".join(target_parts)
        try:
            kept = remember_interrupted(self.scan_case, title, self.live_hits.model.rows)
        except (OSError, ValueError, sqlite3.Error) as exc:
            bg.preview_save_error = f"{tr('Could not retain previews:')} {printable(str(exc))}"
            return 0
        bg.preview_save_error = ""
        return kept

    def set_scan_keep_awake(self, enabled: bool) -> None:
        actions.settings().setValue(scan_awake.SETTING, enabled)
        if self.scan_job is not None:
            self.scan_job.keep_awake(enabled)

    def _scan_awake_warning(self, text: str) -> None:
        self._log(text)
        self.statusBar().showMessage(text, 15000)

    def run_background(self, job: jobs.Job, then: Callable[[int], object] | None = None, *,
                       intercept: Callable[[BackgroundJob, int], bool] | None = None) -> int:
        """One case-writing job at a time in the background (scan, memory scan, correlate)."""
        assert self.case is not None
        if self.auto_rules.running:
            self._error(tr("Wait for the rule update to finish."))
            return 1
        if self.scanning:
            self._error(tr("A scan is already running. Wait for it or cancel it first."))
            return 1
        if self.scan_job is not None and self.scan_job.preview_save_error:
            self._error(tr("Resolve the unsaved previews in the close dialog before starting another job."))
            return 1
        self._log("$ analizator " + shlex.join(job.args) + "  &")
        bg = self.scan_job = BackgroundJob(self, job)
        bg.awake_warning.connect(self._scan_awake_warning)
        if scan_awake.supported():
            bg.keep_awake(actions.settings().value(scan_awake.SETTING, False, type=bool))
        self.scan_case = self.case.dir
        self.scan_status.watch(bg)
        self.scan_progress.track(bg)
        if job.args[:1] == ("scan",):
            if "--deep-search" in job.args:
                self.live_hits.start(deep=True)
            else:
                self.live_hits.start()

            def show_hit(event: str | list[str]) -> None:
                if self.scan_job is bg and self.case is not None and self.case.dir == self.scan_case:
                    self.live_hits.receive(event)
                    if event == "rollback":
                        self.refresh_artifacts()
                    elif self.scan_status.show_btn.isHidden():
                        self.scan_status.show_btn.show()

            bg.live_hit.connect(show_hit)
        if job.args[:1] == ("scan",) and "--hashdb" in job.args:
            def show_preliminary(text: str) -> None:
                if (text == "preliminary: recognized files" and self.scan_job is bg
                        and self.case is not None and self.case.dir == self.scan_case):
                    self.refresh_artifacts()
                    self.scan_status.show_btn.show()

            bg.progress.connect(show_preliminary)
        bg.start()
        on_finish(bg, lambda code: self._scan_done(bg, code, then, intercept))
        self._update_actions()
        return (self.scan_job.code if intercept is not None and self.scan_job is not None else bg.code) or 0

    def _scan_done(self, bg: BackgroundJob, code: int, then: Callable[[int], object] | None,
                   intercept: Callable[[BackgroundJob, int], bool] | None = None) -> None:
        kept = 0
        if self.scan_job is bg and bg.job.args[:1] == ("scan",):
            if code == runner.CANCELLED and bg.keep_previews and self.scan_case is not None:
                kept = self._retain_scan_previews(bg)
            if not bg.preview_save_error:
                self.live_hits.stop()
        retain_error = bg.preview_save_error
        self._log(f"[{bg.job.title}]")
        import_text = ""
        displayed = []
        for line in bg.output:
            if bg.job.args[:1] == ("import-detections",):
                try:
                    parsed = json.loads(line)
                    if isinstance(parsed, dict):
                        import_text = line = format_import_counts(parsed, tr)
                except (ValueError, RecursionError):
                    pass  # Keep original error or diagnostic output.
            displayed.append(line)
            self._log(line)
        self._log(f"exit {code}\n")
        if intercept is not None and intercept(bg, code):
            self.scan_progress.end(bg, "Scan retried")
            return
        same_case = self.case is not None and self.case.dir == self.scan_case
        if same_case:
            if bg.job.args[:2] == ("memory", "scan"):
                # A cancelled memory scan can also have registered a new dump.
                try:
                    self._locations = tuple(self.case.evidence())
                except ERRORS as exc:
                    self._log(str(exc))
            if bg.job.args[:1] == ("scan",):
                self._apply_live_review()
            self.ct.refresh()
            known_view.refresh(self)  # a scan with a hash database records known files
        self._update_actions()
        title = bg.job.title
        disk_scan = bg.job.args[:1] == ("scan",)
        from analizator.commands import EXIT_PARTIAL
        from analizator.scan_priority import review_key

        if code == 0 and "--gui-nsrl-review" in bg.job.args and review_key(bg.output) is not None:
            label = tr("First NSRL pass saved")
            self.scan_status.ended(f"{title}: {label}", same_case)
            self.scan_progress.end(bg, "partial results", label)
        elif bg.job.args[:1] == ("hashlist",) and code == EXIT_PARTIAL:
            label = tr("Hash list saved with coverage warnings")
            warnings = [line.removeprefix("warning: ") for line in displayed if line.startswith("warning: ")]
            self.scan_status.ended(f"{title}: {label}", same_case, "\n".join(warnings))
            self.scan_progress.end(bg, "partial results", label)
        elif code == 0:
            m = re.search(r"artifacts=(\d+) errors=(\d+)", "\n".join(bg.output))
            count = int(m[2]) if m else 0
            found = f": {m[1]} {tr('artifacts')}" if m else ""
            details = ""
            if disk_scan:
                warnings = [line.removeprefix("warning: ") for line in displayed if line.startswith("warning: ")]
                if warnings or count:
                    found += f", {tr('Warnings')}: {count or len(warnings)}"
                    if same_case:
                        details = "\n".join(warnings) or tr("The scan did not provide detailed messages.")
            elif m:
                found += f", {count} {tr('errors')}"
            label = tr("partial results") if count else tr("done")
            if import_text:
                found = f" ({tr('summary in Log')})"
            self.scan_status.ended(f"{tr(title)}: {label}{found}", same_case, details)
            self.scan_progress.end(bg, "partial results" if count else "done", f"{label}{found}")
            if import_text:
                self.scan_status.text.setToolTip(import_text)
        elif code == runner.CANCELLED:
            self.scan_progress.end(bg, "cancelled")
            note = f" · {tr('Previews kept: {}').format(kept)}" if kept else ""
            self.scan_status.ended(f"{title}: {tr('cancelled')}{note}", same_case and disk_scan, retain_error)
            if retain_error:
                self._error(retain_error)
        else:
            tail = "\n".join(displayed[-15:])
            details = ""
            if disk_scan and same_case:
                details = tail or tr("The scan did not provide detailed messages.")
            self.scan_status.ended(f"{title}: {tr('failed')} (exit {code})", False, details)
            self.scan_progress.end(bg, "failed", f"{tr('failed')} (exit {code})")
            saved = self.diagnostic_log.failed_scan(self.scan_case, code)
            if saved:
                self._log(saved)
                tail += "\n" + saved
            self._error(f"{title}: {tr('failed')} (exit {code})\n\n{tail}")
        if then is not None:
            then(code)

    def update_idle(self) -> bool:
        return (not self.scanning and not self._job_depth and not self.documents.task
                and not self.auto_rules.running and QApplication.activeModalWidget() is None)

    def update_installed_rules(self) -> None:
        if not self.auto_rules.check_now():
            self._error(tr("Wait for active work before updating."))

    def _refresh_rules_summary(self) -> None:
        from analizator.rules.installed import attack_catalogue

        attack_catalogue.cache_clear()
        self.ct.dashboard.refresh(self.artifacts.all_rows)

    def rules_dialog(self) -> None:
        """YARA/Sigma/ATT&CK/NSRL content (T-042f); needs no case and reads no evidence."""
        from analizator.gui.rules_dialog import RulesDialog

        if self.auto_rules.running or self.scanning:
            self._error(tr("Wait for active work before updating."))
            return
        RulesDialog(self, run=self.run).exec()
        self._refresh_rules_summary()

    def assistant_dialog(self, selection: tuple[str, dict] | None = None) -> None:
        """Local LLM over the open case (T-045e); reads only the case database, never evidence."""
        from analizator.gui.assistant_dialog import AssistantDialog

        if self.case is None:
            self._error(tr("Open a case first."))
            return
        dialog = AssistantDialog(self, selection=selection)
        try:
            dialog.exec()
        finally:
            dialog.deleteLater()

    def llm_settings(self) -> None:
        """Local LLM endpoint, model, key and limits (T-045g); needs no case."""
        from analizator.gui.llm_settings import LlmSettingsDialog

        LlmSettingsDialog(self).exec()

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt naming
        if self.auto_rules.running:
            self._error(tr("Wait for the rule update to finish."))
            event.ignore()
            return
        if self.program_updates.queued is not None and not self.update_idle():
            self._error(tr("Finish active work before closing with a queued update."))
            event.ignore()
            return
        bg = self.scan_job
        if bg is not None and bg.running:
            disk_scan = bg.job.args[:1] == ("scan",)
            if disk_scan:
                keep = self._choose_scan_previews(closing=True)
                if keep is None:
                    event.ignore()
                    return
                bg.keep_previews = keep
            else:
                ask = QMessageBox.question(self, "analizator", tr("A scan is still running. Stop it and quit?"))
                if ask != QMessageBox.StandardButton.Yes:
                    event.ignore()
                    return
            if self.scan_job is bg:
                bg.cancel()
            if self.scanning or bg.preview_save_error:
                event.ignore()
                return
        elif bg is not None and bg.preview_save_error:
            keep = self._choose_scan_previews(closing=True, retry=True)
            if keep is None:
                event.ignore()
                return
            if keep:
                self._retain_scan_previews(bg)
                if bg.preview_save_error:
                    self._error(bg.preview_save_error)
                    event.ignore()
                    return
            bg.preview_save_error = ""
            self.live_hits.stop()
        if not self.program_updates.before_close():
            event.ignore()
            return
        self.auto_rules.stop()
        view_state.save(self)
        self.documents.stop()
        self.files.close_windows()
        self.key_file = None
        self._session_recovery.clear()
        if self.session:
            self.session.close()
        super().closeEvent(event)


def run(image: str | None, case: str | None, tz: str | None, *, saved_results: bool = False) -> int:
    app = QApplication.instance() or QApplication(sys.argv[:1])
    assert isinstance(app, QApplication)
    app.setApplicationName("analizator")
    app.setWindowIcon(QIcon(str(Path(__file__).with_name("analizator.png"))))
    prefs = actions.settings()
    i18n.init(prefs.value("ui/lang", None))  # type: ignore[arg-type]
    theme.apply(app, str(prefs.value("ui/theme", "system")))
    win = MainWindow(image, case, tz, saved_results=True) if saved_results else MainWindow(image, case, tz)
    win.resize(1280, 800)
    win.show()
    if not image and not case:
        QTimer.singleShot(0, win.open_wizard)  # nothing to show yet: start with the wizard
    return app.exec()
