# FILE: src/analizator/gui/app.py
"""PySide6 main window (T-020c, T-040b): the whole case workflow without a terminal.

Reading evidence goes through gui/model.Session (sandboxed worker). Every change to a case runs as
the matching CLI command in a child process (gui/jobs.py, gui/runner.py), so the audit log is the
same as in the terminal. Every QLabel is PLAIN text; evidence strings never reach rich text.
"""
import shlex
import sys

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QAction
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QDockWidget,
    QFormLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QPlainTextEdit,
    QSpinBox,
    QTabWidget,
    QToolBar,
    QVBoxLayout,
    QWidget,
)

from analizator.commands import Case, _os_user
from analizator.commands_fs import printable
from analizator.gui import jobs, runner
from analizator.gui.case_tabs import CaseTabs
from analizator.gui.casedata import CaseView
from analizator.gui.dialogs import (
    ask_text,
    ask_unlock,
    is_locked_error,
    message,
    pick_dir,
    pick_open,
    pick_save,
)
from analizator.gui.files_view import ERRORS, FilesView
from analizator.gui.model import Session, partition_label
from analizator.gui.scan_dialog import ScanDialog
from analizator.gui.tables import FilterTable
from analizator.imageio import sniff

ARTIFACT_COLUMNS = [("id", "ID"), ("severity", "Severity"), ("module", "Module"), ("kind", "Kind"),
                    ("path", "Path"), ("time", "Time"), ("attack", "ATT&CK"), ("tags", "Tags"),
                    ("detail", "Detail")]
EVIDENCE_ROLE = Qt.ItemDataRole.UserRole


def _label(text: str = "") -> QLabel:
    lbl = QLabel(text)
    lbl.setTextFormat(Qt.TextFormat.PlainText)
    return lbl


class MainWindow(QMainWindow):
    def __init__(self, image: str | None = None, case: str | None = None, tz: str | None = None) -> None:
        super().__init__()
        self.setWindowTitle("analizator")
        self.tz = tz
        self.examiner = _os_user()
        self.case: CaseView | None = None
        self.session: Session | None = None
        self.image: str | None = None
        self.unlocks: dict[str, jobs.Unlock] = {}  # image -> password/key, in memory only
        self.files = FilesView()
        self.files.failed.connect(self._error)
        self.artifacts = FilterTable(ARTIFACT_COLUMNS)
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.tabs = QTabWidget()
        for widget, title in ((self.files, "Files"), (self.artifacts, "Artifacts"), (self.log, "Log")):
            self.tabs.addTab(widget, title)
        self.ct = CaseTabs(self, self.tabs)
        self.setCentralWidget(self.tabs)
        self._build_case_dock()
        self._build_toolbar()
        self.status = _label()
        self.statusBar().addWidget(self.status)
        if case:
            self.open_case(case)
        if image:
            self.load_image(image)

    # -- layout -------------------------------------------------------------------------------
    def _build_case_dock(self) -> None:
        self.case_label = _label("No case open")
        self.case_label.setWordWrap(True)
        self.evidence = QListWidget()
        self.evidence.currentItemChanged.connect(self._evidence_changed)
        self.parts = QComboBox()
        self.parts.currentIndexChanged.connect(self._partition_changed)
        self.volume = QSpinBox()
        self.volume.setRange(0, 99)
        self.volume.setToolTip("APFS volume index inside the container")
        self.volume.valueChanged.connect(self._partition_changed)
        form = QFormLayout()
        form.addRow(_label("Partition"), self.parts)
        form.addRow(_label("APFS volume"), self.volume)
        box = QWidget()
        lay = QVBoxLayout(box)
        lay.addWidget(self.case_label)
        lay.addWidget(_label("Evidence"))
        lay.addWidget(self.evidence, 1)
        lay.addLayout(form)
        dock = QDockWidget("Case", self)
        dock.setObjectName("case")
        dock.setFeatures(QDockWidget.DockWidgetFeature.NoDockWidgetFeatures)
        dock.setWidget(box)
        self.addDockWidget(Qt.DockWidgetArea.LeftDockWidgetArea, dock)

    def _build_toolbar(self) -> None:
        bar = QToolBar("Main")
        bar.setObjectName("main")
        self.addToolBar(bar)
        self.actions_by_name: dict[str, QAction] = {}
        for name, text, slot in (("wizard", "Open evidence (wizard)...", self.open_wizard), (None, "", None),
                                 ("new", "New case...", self._new_case), ("open", "Open case...", self._open_case),
                                 ("add", "Add image...", self._add_image), (None, "", None),
                                 ("scan", "Scan...", self.scan), ("timeline", "Timeline", self.ct.build_timeline),
                                 (None, "", None),
                                 ("tag", "Tag...", lambda: self.ct.annotate("tag")),
                                 ("note", "Note...", lambda: self.ct.annotate("note")),
                                 ("bookmark", "Bookmark...", lambda: self.ct.annotate("bookmark")),
                                 (None, "", None),
                                 ("report", "Report...", self.ct.export_report),
                                 ("verify", "Verify audit", self.ct.verify_audit), (None, "", None),
                                 ("browse", "Browse image (no case)...", self._pick_image),
                                 ("examiner", "Examiner...", self._set_examiner)):
            if name is None:
                bar.addSeparator()
                continue
            action = QAction(text, self)
            action.triggered.connect(lambda _checked=False, f=slot: f())
            bar.addAction(action)
            self.actions_by_name[name] = action
        self._update_actions()

    def _update_actions(self) -> None:
        for name in ("add", "tag", "note", "bookmark", "report", "verify"):
            self.actions_by_name[name].setEnabled(self.case is not None)
        for name in ("scan", "timeline"):
            self.actions_by_name[name].setEnabled(self.case is not None and self.session is not None)

    def _error(self, text: str) -> None:
        message(self, text)

    # -- case ---------------------------------------------------------------------------------
    def _new_case(self) -> None:
        path = pick_save(self, "New case directory (.noindex is added)")
        if path and self.new_case(path):
            self._add_image()

    def new_case(self, path: str) -> bool:
        directory = jobs.case_dir(path)
        try:
            Case(directory, self.examiner, allow_indexing=False).close()
        except ERRORS as exc:
            self._error(str(exc))
            return False
        self._log(f"case created: {directory}")
        return self.open_case(directory)

    def _open_case(self) -> None:
        path = pick_dir(self, "Open case directory (*.noindex)")
        if path:
            self.open_case(path)

    def open_case(self, directory: str) -> bool:
        try:
            view = CaseView(directory)
            evidence = view.evidence()
        except ERRORS as exc:
            self._error(str(exc))
            return False
        self.case = view
        self.case_label.setText(f"{printable(view.name)}\nexaminer: {printable(self.examiner)}")
        if sys.platform == "darwin" and not view.name.endswith(jobs.NOINDEX):
            self._error("This case directory does not end with .noindex: Spotlight may index it and "
                        "commands that change the case will refuse to run. Rename it in Finder.")
        self.evidence.blockSignals(True)
        self.evidence.clear()
        for ev in evidence:
            item = QListWidgetItem(printable(ev.label))
            item.setToolTip(printable(f"{ev.path}\nsize {ev.size}\nsha256 {ev.sha256}"))
            item.setData(EVIDENCE_ROLE, ev.path)
            self.evidence.addItem(item)
        self.evidence.blockSignals(False)
        self.ct.timeline_file = None
        self.ct.refresh()
        if self.evidence.count():
            self.evidence.setCurrentRow(self.evidence.count() - 1)
        self._update_actions()
        return True

    def _add_image(self) -> None:
        if self.case is None:
            return
        path = pick_open(self, "Add evidence image (read-only)")
        if path:
            self.add_image(path)

    def add_image(self, path: str) -> bool:
        assert self.case is not None
        try:
            kind = sniff(path)
        except OSError:
            kind = "unknown"  # the hash job reports the real error
        if kind == "encrypted-dmg" and path not in self.unlocks:
            if not self._ask_unlock(path, "Encrypted disk image: the password is needed to hash it."):
                return False
        job = jobs.hash_job(str(self.case.dir), path, self.examiner, self.unlocks.get(path))
        if self.run(job) != 0:
            return False
        return self.open_case(str(self.case.dir))

    def open_wizard(self) -> bool:
        """Step-by-step case, evidence, unlock, partition, time zone and scan (gui/wizard.py)."""
        from analizator.gui.wizard import OpenWizard
        from analizator.gui.wizard_run import execute

        wiz = OpenWizard(self, self.examiner, self.tz)
        return bool(wiz.exec()) and execute(self, wiz.plan)

    def _set_examiner(self) -> None:
        name = ask_text(self, "Examiner", "Name recorded in the audit log:", self.examiner)
        if name and name.strip():
            self.examiner = name.strip()
            if self.case:
                self.case_label.setText(f"{printable(self.case.name)}\nexaminer: {printable(self.examiner)}")

    def refresh_artifacts(self) -> None:
        try:
            self.artifacts.set_rows(self.case.artifacts(self.tz) if self.case else [])
        except ERRORS as exc:
            self._error(str(exc))

    # -- image --------------------------------------------------------------------------------
    def _evidence_changed(self, item: QListWidgetItem | None, _prev: QListWidgetItem | None = None) -> None:
        if item is not None:
            self.load_image(item.data(EVIDENCE_ROLE))

    def _pick_image(self) -> None:
        path = pick_open(self, "Browse image (read-only, nothing is recorded)")
        if path:
            self.load_image(path)

    def load_image(self, path: str) -> None:
        if self.session:
            self.session.close()
            self.session = None
        self.files.clear()
        self.parts.blockSignals(True)
        self.parts.clear()
        try:
            self.session = self._open_session(path)
        except ERRORS as exc:
            self.parts.blockSignals(False)
            self.image = None
            self._update_actions()
            self._error(str(exc))
            return
        self.image = path
        largest, best = -1, 0
        for i, p in enumerate(self.session.partitions):
            self.parts.addItem(partition_label(p), p.index)
            self.parts.setItemData(i, printable(p.type_id), Qt.ItemDataRole.ToolTipRole)
            if p.length > largest:
                largest, best = p.length, i
        if not self.session.partitions:
            self.parts.addItem("whole image", None)
        self.parts.setCurrentIndex(best)  # the largest partition is usually the one with the data
        self.parts.blockSignals(False)
        self._update_actions()
        self._partition_changed()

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
                return Session(path, self.tz, unlock.pair() if unlock else None)
            except ERRORS as exc:
                if not is_locked_error(str(exc)) or not self._ask_unlock(path, printable(str(exc))):
                    raise

    def target(self) -> jobs.Target | None:
        if self.image is None or self.parts.count() == 0:
            return None
        return jobs.Target(self.image, self.parts.currentData(), self.volume.value(), self.unlocks.get(self.image))

    def _partition_changed(self, _index: int = 0) -> None:
        if not self.session or self.parts.count() == 0:
            return
        self.files.clear()
        try:
            fs_type = self._open_partition()
            self.files.show_root(self.session)
        except ERRORS as exc:
            self.status.setText(printable(f"{self.image}: {exc}"))
            self._error(str(exc))
            return
        self.status.setText(f"{printable(self.session.img.info().path)} | {fs_type}")

    def _open_partition(self) -> str:
        assert self.session is not None and self.image is not None
        while True:
            try:
                return self.session.open_partition(self.parts.currentData(), self.volume.value())
            except ERRORS as exc:
                if not is_locked_error(str(exc)) or not self._ask_unlock(self.image, printable(str(exc))):
                    raise
                self.session.unlock = self.unlocks[self.image].pair()

    # -- jobs ---------------------------------------------------------------------------------
    def run(self, job: jobs.Job) -> int:
        self._log("$ analizator " + shlex.join(job.args))
        code, output = runner.run_job(self, job)
        for line in output:
            if not line.startswith("progress: "):
                self._log(line)
        self._log(f"exit {code}\n")
        return code

    def _log(self, text: str) -> None:
        self.log.appendPlainText(printable(text).replace("\\u000a", "\n"))

    def scan(self) -> None:
        target = self.target()
        if self.case is None or target is None:
            return
        dlg = ScanDialog(self, f"{target.image} partition {target.partition} volume {target.volume}")
        if not dlg.exec():
            return
        self.run_scan(dlg.disabled(), dlg.hashdb_path(), dlg.yara_path())

    def run_scan(self, disabled: list[str], hashdb: str | None = None, yara: str | None = None) -> int:
        target = self.target()
        assert self.case is not None and target is not None
        try:
            job = jobs.scan_job(str(self.case.dir), target, disabled, self.examiner, hashdb, yara, self.tz)
        except ValueError as exc:
            self._error(str(exc))
            return 1
        code = self.run(job)
        self.ct.refresh()
        if code == 0:
            self.tabs.setCurrentWidget(self.artifacts)
        return code

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt naming
        if self.session:
            self.session.close()
        super().closeEvent(event)


def run(image: str | None, case: str | None, tz: str | None) -> int:
    app = QApplication.instance() or QApplication(sys.argv[:1])
    app.setApplicationName("analizator")
    win = MainWindow(image, case, tz)
    win.resize(1280, 800)
    win.show()
    if not image and not case:
        QTimer.singleShot(0, win.open_wizard)  # nothing to show yet: start with the wizard
    return app.exec()
