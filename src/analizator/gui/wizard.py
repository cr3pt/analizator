# FILE: src/analizator/gui/wizard.py
""""Open evidence" wizard (T-040e): case -> evidence -> encryption -> partition -> options -> summary.

The wizard only collects and checks values (gui/wizard_plan.Plan); execute() then drives the main
window, which runs every step as the same CLI command as before (audit log, sandbox, unlock env).
"""
from zoneinfo import available_timezones

from PySide6.QtWidgets import (
    QButtonGroup,
    QCheckBox,
    QComboBox,
    QFormLayout,
    QListWidget,
    QListWidgetItem,
    QPlainTextEdit,
    QPushButton,
    QRadioButton,
    QSpinBox,
    QWidget,
    QWizard,
)

from analizator.case_index import stamp
from analizator.commands_fs import printable
from analizator.gui import case_credentials, scan_scope
from analizator.gui import wizard_plan as wp
from analizator.gui.case_tabs import COMMON_ZONES
from analizator.gui.casedata import CaseView
from analizator.gui.dialogs import ask_unlock, is_locked_error
from analizator.gui.i18n import tr
from analizator.gui.jobs import detector_help
from analizator.gui.model import Session, partition_label
from analizator.gui.open_task import run_open
from analizator.gui.rules_model import installed_scan_defaults
from analizator.gui.scan_dialog import ScanDialog
from analizator.gui.scan_options import ScanOptions
from analizator.gui.wizard_pages import ERRORS, CasePage, Page, SourcePage, UnlockPage, plain
from analizator.rules.installed import KEYWORD
from analizator.scan_scope import outside_profile

ROLE = 0x0100  # Qt.ItemDataRole.UserRole


class PartitionPage(Page):
    def __init__(self) -> None:
        super().__init__("Partition", "The partition table is read in the sandboxed worker. "
                                      "Next opens the chosen file system once to check that it can be read.")
        self.active_session: Session | None = None
        self.timings: list[str] = []
        self.parts = QListWidget()
        self.volume = QSpinBox()
        self.volume.setRange(0, 99)
        self.info = plain()
        form = QFormLayout()
        form.addRow(self.info)
        form.addRow(tr("Partition"), self.parts)
        form.addRow(tr("APFS volume"), self.volume)
        self.ids = QPushButton(tr("Read BitLocker IDs for selected partition"))
        self.ids.clicked.connect(self.read_ids)
        form.addRow(self.ids)
        self.body.addLayout(form)
        self.finish_layout()

    def initializePage(self) -> None:  # noqa: N802 - Qt naming
        self.release()
        self.parts.clear()
        self.error.clear()
        self.volume.setValue(self.plan.volume)
        self.ids.setEnabled(self.plan.source != "device")
        if self.plan.source == "device":
            self.info.setText("The partitions are read from the new image after acquisition; "
                              "the largest one is opened.")
            self.parts.setEnabled(False)
            return
        self.parts.setEnabled(True)
        try:
            parts = self._session().partitions
        except ERRORS as exc:
            self.info.setText("")
            self.error.setText(printable(self._hint(exc)))
            return
        self.info.setText(f"{len(parts)} partition(s)" if parts else
                          "No partition table: the whole image is one file system.")
        best = max(range(len(parts)), key=lambda i: parts[i].length, default=0)
        for i, p in enumerate(parts):
            if not self.plan.auto_partition and p.index == self.plan.partition:
                best = i
            item = QListWidgetItem(partition_label(p))
            item.setData(ROLE, p.index)
            self.parts.addItem(item)
        if not parts:
            item = QListWidgetItem(tr("whole image"))
            item.setData(ROLE, None)
            self.parts.addItem(item)
        self.parts.setCurrentRow(best)

    def read_ids(self) -> None:
        item = self.parts.currentItem()
        if item is None:
            return
        plan = self.plan
        plan.partition, plan.auto_partition, plan.volume = item.data(ROLE), False, self.volume.value()
        plan.locked = ""
        try:
            session, index = self._session(), plan.partition
            plan.locked = run_open(self, tr("BitLocker identifiers"), lambda: session.bitlocker_ids(index),
                                   self.timings.append)
        except ERRORS as exc:
            self.error.setText(printable(self._hint(exc)))
            return
        if self.plan.saved_keys_ready():
            self.info.setText(printable(plan.locked))
        else:
            self.wizard().back()

    def cleanupPage(self) -> None:  # noqa: N802 - Qt naming
        # Back does not call initializePage on an already visited wizard page.
        item = self.parts.currentItem()
        if item and self.plan.source != "device":
            if self.plan.partition != item.data(ROLE):
                self.plan.locked = ""
            self.plan.partition, self.plan.auto_partition = item.data(ROLE), False
            self.plan.volume = self.volume.value()
        if self.plan.locked:
            for page_id in self.wizard().pageIds():
                page = self.wizard().page(page_id)
                if isinstance(page, UnlockPage):
                    page.show_ids()
                    break
        self.release()
        super().cleanupPage()

    def release(self) -> None:
        session, self.active_session = self.active_session, None
        if session is not None:
            session.close()

    def _session(self) -> Session:
        if self.active_session is None:
            path, unlock = self.plan.image, self.plan.unlock
            pair, key_id = (unlock.pair(), unlock.key_id) if unlock else (None, None)
            self.active_session = run_open(self, tr("Image and partition table"),
                                           lambda: Session(path, None, pair, key_id),
                                           self.timings.append, Session.close)
        return self.active_session

    @staticmethod
    def _hint(exc: BaseException) -> str:
        if "EWF read failed" in str(exc):
            message = str(exc)
            if "E01 end=next," in message:
                return tr("EWF_NEXT_HINT") + " " + message
            if "E01 end=done," in message:
                return tr("EWF_DONE_HINT") + " " + message
            return tr("EWF_READ_HINT") + " " + message
        if is_locked_error(str(exc)):
            return f"{exc}\nGo Back and enter the password, recovery key or .BEK file with its legal basis."
        return str(exc)

    def check(self) -> None:
        p = self.plan
        p.volume = self.volume.value()
        p.detector_scope = None
        if p.source == "device":
            p.auto_partition, p.partition = True, None
            return
        item = self.parts.currentItem()
        if item is None:
            raise ValueError(self.error.text() or "choose a partition")
        p.auto_partition, p.partition = False, item.data(ROLE)
        if p.saved_keys_ready():
            # A manual fallback on an earlier visit is not input for a different selection.
            p.unlock = None
        try:
            session, index, volume = self._session(), p.partition, p.volume

            def check_partition() -> str:
                return session.open_partition(index, volume)

            def opening() -> str:
                return run_open(self, tr("Opening partition"), check_partition, self.timings.append)

            try:
                fs_type = opening()
            except ERRORS as exc:
                if not p.saved_keys_ready() or not is_locked_error(str(exc)):
                    raise
                why = str(exc)
                saved = None
                if "BitLocker volume is locked" in why and p.key_file is not None:
                    actual, info = run_open(self, tr("Reading BitLocker metadata"),
                                            lambda: session.bitlocker_metadata(index), self.timings.append)
                    target = case_credentials.scope(CaseView(p.case), p.image, session.img, actual, info)
                    if target is not None and target.attachment == stamp(session.img, p.image):
                        saved = case_credentials.load(p.key_file, target)
                if saved is not None:
                    session.unlock, session.key_id = saved.pair(), saved.key_id
                    try:
                        fs_type = opening()
                    except ERRORS as saved_error:
                        if not is_locked_error(str(saved_error)):
                            raise
                        why = str(saved_error)
                    else:
                        why = ""
                    finally:
                        session.unlock = session.key_id = None
                if why:
                    manual = ask_unlock(self, p.image, why)
                    if manual is None:
                        raise ValueError(tr("Unlock cancelled.")) from None
                    try:
                        session.unlock, session.key_id = manual.pair(), manual.key_id
                        fs_type = opening()
                        p.unlock = manual
                    finally:
                        session.unlock = session.key_id = None
        except ERRORS as exc:
            self.plan.locked = str(exc) if is_locked_error(str(exc)) else ""
            raise ValueError(self._hint(exc)) from exc
        p.detector_scope = getattr(session, "_scan_scope", None)
        self.release()
        self.plan.locked = ""
        self.info.setText(f"File system: {fs_type}")


class OptionsPage(Page):
    def __init__(self, tz: str | None) -> None:
        super().__init__("Analysis mode", "Choose how to open this evidence. The summary on the next page shows what will run.")
        self.tz = QComboBox()
        self.tz.setEditable(True)
        self.tz.addItems(COMMON_ZONES + sorted(available_timezones() - set(COMMON_ZONES)))
        self.tz.setCurrentText(tz or "UTC")
        self.modes = QButtonGroup(self)
        self.quick = QRadioButton(tr("Quick preview"))
        self.preliminary = QRadioButton(tr("Preliminary scan"))
        self.full = QRadioButton(tr("Full scan"))
        for choice in (self.quick, self.preliminary, self.full):
            self.modes.addButton(choice)
        self.quick.setChecked(True)
        self._source: tuple[str, bool, str, str] | None = None
        self._profile_key: tuple | None = None
        self._automatic_off: frozenset[str] = frozenset()
        self.register_preview = QCheckBox(tr("Register this image in the case without scanning"))
        self.notice = plain()
        self.quick_hint = plain()
        self.preliminary_hint = plain()
        self.full_hint = plain(tr("Run the selected detectors without using the hash database to change scan order."))
        self.detectors = QPushButton(tr("Detectors, hash database, YARA, ClamAV..."))
        self.detectors.clicked.connect(self._choose)
        self.chosen = plain(tr("All detectors."))
        self.timeline = QCheckBox(tr("Build the MACB timeline after the scan"))
        form = QFormLayout()
        for choice, hint in ((self.quick, self.quick_hint), (self.preliminary, self.preliminary_hint),
                             (self.full, self.full_hint)):
            hint.setContentsMargins(24, 0, 0, 5)
            form.addRow(choice)
            form.addRow(hint)
            if choice is self.quick:
                self.register_preview.setContentsMargins(24, 0, 0, 5)
                form.addRow(self.register_preview)
        form.addRow(self.notice)
        form.addRow(self.detectors, self.chosen)
        form.addRow(self.timeline)
        form.addRow(tr("Time zone"), self.tz)
        self.body.addLayout(form)
        self.finish_layout()
        self.modes.buttonToggled.connect(self._controls)
        self.register_preview.toggled.connect(self._controls)

    def initializePage(self) -> None:  # noqa: N802 - Qt naming
        source = (self.plan.case, self.plan.new_case, self.plan.source, self.plan.image)
        if source != self._source:
            self._source = source
            self.quick.setChecked(True)
            self.register_preview.setChecked(False)
            self.timeline.setChecked(False)
        self._apply_profile()
        self._show_scan_options()
        self._controls()

    def _apply_profile(self) -> None:
        p = self.plan
        key = (p.case, p.image, p.partition, p.volume, p.detector_scope)
        if self._profile_key == key:
            return
        self._profile_key = key
        catalog = tuple(detector_help())
        disabled = set(p.disabled) - self._automatic_off
        self._automatic_off = outside_profile(p.detector_scope, catalog) - disabled
        p.disabled = [name for name in catalog if name in disabled or name in self._automatic_off]

    def _standalone_allowed(self) -> bool:
        window = self.wizard().parentWidget()
        return self.plan.new_case and self.plan.can_preview() and getattr(window, "case", None) is None

    def _controls(self, *_args: object) -> None:
        plan = self.plan
        disk = plan.source != wp.MEMORY
        quick = self.quick.isChecked()
        may_preview = disk and self._standalone_allowed()
        standalone = quick and may_preview and not self.register_preview.isChecked()
        if plan.hashdb_last and self.preliminary.isChecked():
            self.full.setChecked(True)
        self.preliminary.setEnabled(disk and bool(plan.hashdb) and not plan.hashdb_last)
        self.preliminary_hint.setText(tr(
            "Hash database first, then unrecognized files. Recognized files are scanned afterward in the background."
            if plan.hashdb else "Set a hash database below to enable preliminary scan."))
        self.quick_hint.setText(tr("Browse the evidence without starting disk detectors."))
        self.register_preview.setVisible(quick and may_preview)
        notices = []
        if standalone:
            notices.append(tr("PREVIEW_NOTICE"))
        elif plan.source == "image":
            notices.append(tr("PREVIEW_HASH"))
        elif plan.source == "device":
            notices.append(tr("The device is acquired before the volume can be opened."))
        if plan.memory and (not disk or quick):
            notices.append(tr("The selected memory dump is still analyzed separately."))
        self.notice.setText("\n".join(notices))
        self.notice.setVisible(bool(notices))
        for widget in (self.quick, self.quick_hint, self.preliminary, self.preliminary_hint, self.full,
                       self.full_hint, self.detectors, self.chosen, self.timeline):
            widget.setVisible(disk)
        self.detectors.setEnabled(disk)
        self.timeline.setEnabled(disk and not quick)

    def _choose(self) -> None:
        self._apply_profile()
        dlg = ScanDialog(self, self.plan.image)
        try:
            dlg.preliminary.hide()  # The wizard has its own single choice of scan mode.
            for name, box in dlg.boxes.items():
                box.setChecked(name not in self.plan.disabled)
            dlg.hashdb.setText(self.plan.hashdb or "")
            dlg.defer_known.setChecked(not self.plan.hashdb_last)
            dlg.yara.setText(self.plan.yara or "")
            dlg.clamav.setText(self.plan.clamav or "")
            dlg.configure_scope(self.plan.detector_scope, preserve=True)
            if dlg.exec():
                self.plan.disabled, self.plan.hashdb, self.plan.yara = dlg.disabled(), dlg.hashdb_path(), dlg.yara_path()
                self.plan.clamav = dlg.clamav_db()
                self.plan.hashdb_last = dlg.hashdb_last()
                self._show_scan_options()
                self._controls()
        finally:
            dlg.deleteLater()

    def _show_scan_options(self) -> None:
        off = ", ".join(self.plan.disabled)
        extra = [f"{name}: {tr('Installed') if value == KEYWORD else value}"
                 for name, value in (("NSRL", self.plan.hashdb), ("YARA", self.plan.yara), ("ClamAV", self.plan.clamav))
                 if value]
        detectors = tr("Disabled: {detectors}").format(detectors=off) if off else tr("All detectors.")
        self.chosen.setText("\n".join([detectors, *extra]))

    def validatePage(self) -> bool:  # noqa: N802 - Qt naming
        self._apply_profile()
        if not super().validatePage():
            return False
        p = self.plan
        if p.scan:
            options = ScanOptions(tuple(p.disabled), p.hashdb, p.yara, p.clamav, p.preliminary, hashdb_last=p.hashdb_last)
            reviewed = scan_scope.review(self, p.detector_scope, options)
            if reviewed is None:
                return False
            if reviewed.disabled != options.disabled:
                p.disabled = list(reviewed.disabled)
                self._show_scan_options()
        return True

    def check(self) -> None:
        p = self.plan
        p.tz = wp.check_tz(self.tz.currentText())
        disk = p.source != wp.MEMORY
        p.preview_only = (disk and self.quick.isChecked() and self._standalone_allowed()
                          and not self.register_preview.isChecked())
        p.scan = disk and not self.quick.isChecked()
        p.preliminary = p.scan and self.preliminary.isChecked()
        p.timeline = p.scan and self.timeline.isChecked()
        if p.preliminary and not p.hashdb:
            raise ValueError(tr("Preliminary scan requires a hash database."))
        if p.scan:
            p.scan_job()  # Validate the selected detectors before executing any disk job.


class SummaryPage(Page):
    def __init__(self) -> None:
        super().__init__("Summary", "Finish runs these steps in order; each one opens a progress window "
                                    "and stops the chain if it fails.")
        self.text = QPlainTextEdit()
        self.text.setReadOnly(True)
        self.body.addWidget(self.text, 1)
        self.finish_layout()

    def initializePage(self) -> None:  # noqa: N802 - Qt naming
        self.text.setPlainText(printable(self.plan.summary()).replace("\\u000a", "\n"))

    def check(self) -> None:
        return None


class OpenWizard(QWizard):
    def __init__(self, parent: QWidget | None, examiner: str, tz: str | None) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("Open evidence"))
        self.setOption(QWizard.WizardOption.NoBackButtonOnStartPage)
        self.setWizardStyle(QWizard.WizardStyle.ModernStyle)  # same look on every OS
        defaults = installed_scan_defaults()
        self.plan = wp.Plan(examiner=examiner, tz=tz, hashdb=defaults.get("hashdb"),
                            yara=defaults.get("yara"), clamav=defaults.get("clamav"))
        partition = PartitionPage()
        self.timings = partition.timings
        self.finished.connect(partition.release)
        self.pages = (CasePage(examiner), SourcePage(), UnlockPage(), partition, OptionsPage(tz),
                      SummaryPage())
        ids = [self.addPage(page) for page in self.pages]
        self.partition_id, self.options_id = ids[3], ids[4]
        self.resize(760, 560)
