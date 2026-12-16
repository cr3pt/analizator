# FILE: src/analizator/gui/wizard.py
""""Open evidence" wizard (T-040e): case -> evidence -> encryption -> partition -> options -> summary.

The wizard only collects and checks values (gui/wizard_plan.Plan); execute() then drives the main
window, which runs every step as the same CLI command as before (audit log, sandbox, unlock env).
"""
from zoneinfo import available_timezones

from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFormLayout,
    QListWidget,
    QListWidgetItem,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QWidget,
    QWizard,
)

from analizator.commands_fs import printable
from analizator.gui import wizard_plan as wp
from analizator.gui.case_tabs import COMMON_ZONES
from analizator.gui.dialogs import is_locked_error
from analizator.gui.i18n import tr
from analizator.gui.model import Session, partition_label
from analizator.gui.scan_dialog import ScanDialog
from analizator.gui.wizard_pages import ERRORS, CasePage, Page, SourcePage, UnlockPage, plain

ROLE = 0x0100  # Qt.ItemDataRole.UserRole


class _Closing:
    def __init__(self, session: Session) -> None:
        self.session = session

    def __enter__(self) -> Session:
        return self.session

    def __exit__(self, *exc: object) -> None:
        self.session.close()


class PartitionPage(Page):
    def __init__(self) -> None:
        super().__init__("Partition", "The partition table is read in the sandboxed worker. "
                                      "Next opens the chosen file system once to check that it can be read.")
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
            with self._session() as s:
                parts = s.partitions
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
            with self._session() as session:
                plan.locked = session.bitlocker_ids(plan.partition)
        except ERRORS as exc:
            self.error.setText(printable(self._hint(exc)))
            return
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
        super().cleanupPage()

    def _session(self) -> _Closing:
        unlock = self.plan.unlock
        return _Closing(Session(self.plan.image, None, unlock.pair() if unlock else None,
                                       unlock.key_id if unlock else None))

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
        if p.source == "device":
            p.auto_partition, p.partition = True, None
            return
        item = self.parts.currentItem()
        if item is None:
            raise ValueError(self.error.text() or "choose a partition")
        p.auto_partition, p.partition = False, item.data(ROLE)
        try:
            with self._session() as s:
                fs_type = s.open_partition(p.partition, p.volume)
        except ERRORS as exc:
            self.plan.locked = str(exc) if is_locked_error(str(exc)) else ""
            raise ValueError(self._hint(exc)) from exc
        self.plan.locked = ""
        self.info.setText(f"File system: {fs_type}")


class OptionsPage(Page):
    def __init__(self, tz: str | None) -> None:
        super().__init__("Analysis", "Times are stored in UTC; the zone only changes how they are shown "
                                     "(timeline, artifacts, report).")
        self.tz = QComboBox()
        self.tz.setEditable(True)
        self.tz.addItems(COMMON_ZONES + sorted(available_timezones() - set(COMMON_ZONES)))
        self.tz.setCurrentText(tz or "UTC")
        self.preview = QCheckBox(tr("PREVIEW_ONLY"))
        self.preview.toggled.connect(self._controls)
        self.notice = plain()
        self.scan = QCheckBox(tr("Scan with detectors (persistence, malware, artifacts)"))
        self.scan.setChecked(True)
        self.detectors = QPushButton(tr("Detectors, hash database, YARA, ClamAV..."))
        self.detectors.clicked.connect(self._choose)
        self.scan.toggled.connect(self._controls)
        self.chosen = plain(tr("All detectors."))
        self.timeline = QCheckBox(tr("Build the MACB timeline after the scan"))
        form = QFormLayout()
        form.addRow(tr("Time zone"), self.tz)
        form.addRow(self.preview)
        form.addRow(self.notice)
        form.addRow(self.scan)
        form.addRow(self.detectors, self.chosen)
        form.addRow(self.timeline)
        self.body.addLayout(form)
        self.finish_layout()

    def initializePage(self) -> None:  # noqa: N802 - Qt naming
        window = self.wizard().parentWidget()
        allowed = self.plan.can_preview() and getattr(window, "case", None) is None
        self.preview.setVisible(allowed)
        self.preview.setChecked(allowed and self.plan.preview_only)
        self.notice.setVisible(self.plan.source == "image")
        self._controls()

    def _controls(self) -> None:
        preview = self.preview.isChecked()
        disk = self.plan.source != wp.MEMORY and not preview
        self.notice.setText(tr("PREVIEW_NOTICE" if preview else "PREVIEW_HASH"))
        for widget in (self.scan, self.detectors, self.chosen, self.timeline):
            widget.setVisible(not preview)
        self.scan.setEnabled(disk)
        self.detectors.setEnabled(disk and self.scan.isChecked())
        self.chosen.setEnabled(self.detectors.isEnabled())
        self.timeline.setEnabled(disk)

    def _choose(self) -> None:
        dlg = ScanDialog(self, self.plan.image)
        for name, box in dlg.boxes.items():
            box.setChecked(name not in self.plan.disabled)
        dlg.hashdb.setText(self.plan.hashdb or "")
        dlg.yara.setText(self.plan.yara or "")
        dlg.clamav.setText(self.plan.clamav or "")
        if dlg.exec():
            self.plan.disabled, self.plan.hashdb, self.plan.yara = dlg.disabled(), dlg.hashdb_path(), dlg.yara_path()
            self.plan.clamav = dlg.clamav_db()
            off = ", ".join(self.plan.disabled)
            extra = [x for x in (self.plan.hashdb, self.plan.yara, self.plan.clamav and f"ClamAV {self.plan.clamav}")
                     if x]
            self.chosen.setText((f"Disabled: {off}" if off else "All detectors.") +
                                (f"\nAlso: {', '.join(extra)}" if extra else ""))

    def check(self) -> None:
        p = self.plan
        p.tz = wp.check_tz(self.tz.currentText())
        p.preview_only = p.can_preview() and self.preview.isChecked()
        p.scan, p.timeline = self.scan.isChecked(), self.timeline.isChecked()
        if p.source == wp.MEMORY or p.preview_only:
            p.scan, p.timeline = False, False
            return
        if p.scan:
            p.scan_job()  # unknown detectors / nothing enabled -> ValueError here, not after acquisition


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
        self.plan = wp.Plan(examiner=examiner, tz=tz)
        self.pages = (CasePage(examiner), SourcePage(), UnlockPage(), PartitionPage(), OptionsPage(tz),
                      SummaryPage())
        ids = [self.addPage(page) for page in self.pages]
        self.options_id = ids[4]
        self.resize(760, 560)
