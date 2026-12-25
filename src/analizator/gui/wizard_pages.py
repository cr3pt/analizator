# FILE: src/analizator/gui/wizard_pages.py
"""First pages of the "Open evidence" wizard (T-040e): case, evidence source, encryption.

Each page checks its fields with gui/wizard_plan when Next is pressed and shows what to fix in
a plain-text line; Next does nothing until the page is valid. Labels are PLAIN text only.
"""
import sys
from pathlib import Path
from typing import cast

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices, QStandardItemModel
from PySide6.QtWidgets import (
    QButtonGroup,
    QCheckBox,
    QComboBox,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QRadioButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
    QWizardPage,
)

from analizator.case_index import Results
from analizator.commands_fs import printable
from analizator.gui import case_vault
from analizator.gui import memory_open as mo
from analizator.gui import unpack_model as um
from analizator.gui import wizard_plan as wp
from analizator.gui.case_fields import NewCaseFields
from analizator.gui.case_key_dialog import open_case_keys
from analizator.gui.casedata import CaseView
from analizator.gui.dialogs import pick_dir, pick_open, pick_save
from analizator.gui.i18n import tr
from analizator.gui.unlock_fields import UnlockFields
from analizator.gui.view_state import ERRORS as VIEW_ERRORS

ERRORS = (OSError, ValueError, RuntimeError)


def plain(text: str = "", wrap: bool = True) -> QLabel:
    lbl = QLabel(printable(text).replace("\\u000a", "\n"))
    lbl.setTextFormat(Qt.TextFormat.PlainText)
    lbl.setWordWrap(wrap)
    return lbl


def path_row(edit: QLineEdit, *buttons: tuple[str, object]) -> QWidget:
    row = QWidget()
    lay = QHBoxLayout(row)
    lay.setContentsMargins(0, 0, 0, 0)
    lay.addWidget(edit, 1)
    for text, slot in buttons:
        btn = QPushButton(tr(text))
        btn.clicked.connect(lambda _=False, f=slot: f())
        lay.addWidget(btn)
    return row


class Page(QWizardPage):
    """validatePage() runs check(); a ValueError is shown on the page instead of moving on."""

    def __init__(self, title: str, subtitle: str) -> None:
        super().__init__()
        self.setTitle(tr(title))
        self.setSubTitle(tr(subtitle))
        self.error = plain()
        self.error.setProperty("role", "error")
        self.body = QVBoxLayout(self)

    @property
    def plan(self) -> wp.Plan:
        return self.wizard().plan  # type: ignore[attr-defined]

    def finish_layout(self) -> None:
        self.body.addStretch()
        self.body.addWidget(self.error)

    def check(self) -> None:
        raise NotImplementedError

    def validatePage(self) -> bool:  # noqa: N802 - Qt naming
        try:
            self.check()
        except ERRORS as exc:
            self.error.setText(printable(str(exc)))
            return False
        self.error.clear()
        return True


class CasePage(Page):
    def __init__(self, examiner: str) -> None:
        super().__init__("Case", "Every command is recorded in the case's audit log. "
                                 "A new case directory gets the .noindex suffix so Spotlight skips it.")
        self.new = QRadioButton(tr("New case"))
        self.existing = QRadioButton(tr("Open existing case"))
        self.new.setChecked(True)
        self.fields = NewCaseFields()
        self.vault = QCheckBox(tr("Store the new case on an encrypted volume"))
        self.vault.setVisible(sys.platform in case_vault.SUPPORTED)
        self.vault_setup = QWidget()
        vault_layout = QVBoxLayout(self.vault_setup)
        vault_layout.setContentsMargins(0, 0, 0, 0)
        setup = "CASE_VAULT_SETUP" if sys.platform == "darwin" else "CASE_VAULT_SETUP_LINUX"
        vault_layout.addWidget(plain(tr(setup)))
        if sys.platform == "darwin":
            disk_utility = QPushButton(tr("Open Disk Utility"))
            disk_utility.clicked.connect(self._disk_utility)
            vault_layout.addWidget(disk_utility)
        self.vault_setup.hide()
        self.vault.toggled.connect(self._vault_toggle)
        self.path = QLineEdit()
        self.path.setPlaceholderText(str(wp.default_case_root() / "case-2026-001.noindex"))
        existing = QWidget()
        ex_form = QFormLayout(existing)
        ex_form.setContentsMargins(0, 0, 0, 0)
        ex_form.addRow(tr("Case directory"), path_row(self.path, ("Choose folder...", self._browse)))
        self.stack = QStackedWidget()
        self.stack.addWidget(self.fields)
        self.stack.addWidget(existing)
        self.existing.toggled.connect(self._case_mode)
        self.examiner = QLineEdit(examiner)
        form = QFormLayout()
        form.addRow(self.new)
        form.addRow(self.existing)
        self.body.addLayout(form)
        self.body.addWidget(self.stack)
        self.body.addWidget(self.vault)
        self.body.addWidget(self.vault_setup)
        tail = QFormLayout()
        tail.addRow(tr("Examiner"), self.examiner)
        self.body.addLayout(tail)
        self.finish_layout()

    def _case_mode(self, existing: bool) -> None:
        self.stack.setCurrentIndex(1 if existing else 0)
        self.vault.setVisible(not existing and sys.platform in case_vault.SUPPORTED)
        self.vault_setup.setVisible(not existing and self.vault.isChecked() and sys.platform in case_vault.SUPPORTED)

    def _vault_toggle(self, enabled: bool) -> None:
        self.vault_setup.setVisible(enabled and self.new.isChecked())
        if sys.platform != "darwin":
            return
        location = Path(self.fields.location.text().strip()).expanduser()
        if enabled and location.parent != case_vault.VOLUMES:
            self.fields.location.setText(str(case_vault.VOLUMES))
        elif not enabled and location == case_vault.VOLUMES:
            self.fields.location.setText(str(wp.default_case_root()))

    def _disk_utility(self) -> None:
        app = "/System/Applications/Utilities/Disk Utility.app"
        if not QDesktopServices.openUrl(QUrl.fromLocalFile(app)):
            self.error.setText(tr("Open Disk Utility from the Applications folder."))

    def _browse(self) -> None:
        if path := pick_dir(self, "Open case directory (*.noindex)", self.path.text()):
            self.path.setText(path)

    def check(self) -> None:
        previous_case = self.plan.case
        self.plan.new_case = self.new.isChecked()
        self.plan.examiner = wp.check_examiner(self.examiner.text())
        self.plan.vault_mount = None
        if self.plan.new_case:
            self.plan.key_file = None
            self.plan.key_file_checked = None
            if self.vault.isChecked():
                try:
                    self.plan.vault_mount = case_vault.check_mount(self.fields.location.text())
                except ValueError as exc:
                    raise ValueError(tr(str(exc))) from None
            self.plan.case = wp.check_case(self.fields.path(), True)
            if self.plan.vault_mount is not None and Path(self.plan.case).exists():
                raise ValueError(tr("This case directory already exists. Choose a new case name."))
        else:
            self.plan.case = wp.check_case(self.path.text(), False)
            self.path.setText(self.plan.case)
            directory = Path(self.plan.case).resolve()
            if self.plan.key_file_checked != directory:
                self.plan.key_file = None
                self.plan.key_file_checked = directory
                main = self.wizard().parentWidget()
                cached = getattr(main, "key_file", None)
                if cached is not None and cached.directory == directory:
                    self.plan.key_file = cached
                else:
                    self.plan.key_file = open_case_keys(self, directory)
        if previous_case != self.plan.case:
            self.plan.image, self.plan.locked, self.plan.unlock = "", "", None
            self.plan.partition, self.plan.volume, self.plan.auto_partition = None, 0, True


class SourcePage(Page):
    def __init__(self) -> None:
        super().__init__("Evidence", "Evidence is only read. Images are decoded in the sandboxed worker; "
                                     "nothing is mounted or opened by another application.")
        self.kinds = QButtonGroup(self)
        self.stack = QStackedWidget()
        row = QHBoxLayout()
        for i, text in enumerate(("Evidence already in the case", "Image file", "Device (acquire an image)")):
            btn = QRadioButton(tr(text))
            self.kinds.addButton(btn, i)
            row.addWidget(btn)
        self.kinds.idToggled.connect(self._kind_toggled)
        self.existing = QComboBox()
        self.image = QLineEdit()
        self.image.editingFinished.connect(self._sniff)
        self.detected = plain()
        self.device, self.out = QLineEdit(), QLineEdit()
        self.device.setPlaceholderText(wp.device_hint())
        self.fmt = QComboBox()
        self.fmt.addItem(tr("RAW (dd)"), "raw")
        self.fmt.addItem(tr("EnCase E01"), "e01")
        self.meta = {name: QLineEdit() for name in ("case-number", "evidence-number", "description", "notes")}
        self.stack.addWidget(self._form(("Evidence", self.existing)))
        self.stack.addWidget(self._form(("Image", path_row(self.image, ("Browse...", self._browse_image),
                                                           ("Bundle...", self._browse_bundle),
                                                           ("Unpack...", self._unpack))),
                                        ("Format", self.detected)))
        self.stack.addWidget(self._form(("Source", self.device), ("", plain(wp.device_hint())),
                                        ("New image", path_row(self.out, ("Browse...", self._browse_out))),
                                        ("Format", self.fmt),
                                        *((f"E01 {k.replace('-', ' ')}", e) for k, e in self.meta.items())))
        self.memory = QLineEdit()
        mem = QFormLayout()
        mem.addRow(plain(tr("WIZARD_MEMORY_HINT")))
        mem.addRow(tr("Memory dump (optional)"), path_row(self.memory, ("Browse...", self._browse_memory)))
        self.body.addLayout(row)
        self.body.addWidget(self.stack)
        self.body.addLayout(mem)
        self.finish_layout()

    def _browse_memory(self) -> None:
        from analizator.gui.memory_tab import DUMP_FILTER

        if path := pick_open(self, "Memory dump", tr(DUMP_FILTER), start=self.memory.text()):
            self.memory.setText(path)

    def nextId(self) -> int:  # noqa: N802 - Qt naming
        """A memory dump as the evidence skips encryption and partition (T-059h)."""
        if self.plan.source == wp.MEMORY:
            return self.wizard().options_id  # type: ignore[attr-defined]
        return super().nextId()

    def _kind_toggled(self, index: int, on: bool) -> None:
        if on:
            self.stack.setCurrentIndex(index)

    @staticmethod
    def _form(*rows: tuple[str, QWidget]) -> QWidget:
        box = QWidget()
        form = QFormLayout(box)
        for label, widget in rows:
            form.addRow(tr(label) if label else label, widget)
        return box

    def initializePage(self) -> None:  # noqa: N802 - Qt naming
        self.existing.clear()
        self.memory_evidence: set[str] = set()
        self.saved_source: tuple[str, int | None, int] | None = None
        if not self.plan.new_case:
            try:
                for ev in CaseView(self.plan.case).evidence():
                    self.existing.addItem(printable(ev.label), ev.path)
                    if ev.format == "memory":
                        self.memory_evidence.add(ev.path)
            except ERRORS as exc:
                self.error.setText(printable(str(exc)))
            try:
                view = Results(Path(self.plan.case)).get("case", "view")
                source = view.get("source") if isinstance(view, dict) else None
                if isinstance(source, list) and len(source) == 5:
                    path, part, volume = source[:3]
                    if (isinstance(path, str) and (index := self.existing.findData(path)) >= 0
                            and (part is None or type(part) is int) and type(volume) is int and 0 <= volume <= 99):
                        self.existing.setCurrentIndex(index)
                        self.saved_source = (path, part, volume)
            except VIEW_ERRORS:
                pass  # The saved view is optional; the ordinary evidence selection stays available.
        has = self.existing.count() > 0
        self.kinds.button(0).setEnabled(has)
        self.kinds.button(0 if has else 1).setChecked(True)

    def _browse_image(self) -> None:
        if path := pick_open(self, "Evidence image (read-only)", start=self.image.text()):
            self.image.setText(path)
            self._sniff()

    def _browse_bundle(self) -> None:
        if path := pick_dir(self, "Sparse bundle (*.sparsebundle)", self.image.text()):
            self.image.setText(path)
            self._sniff()

    def _browse_out(self) -> None:
        if path := pick_save(self, "New image file (never overwritten)", start=self.out.text()):
            self.out.setText(path)

    def _unpack(self) -> None:
        """Archived image (zip, gzip, ...): unpack it and use the unpacked image."""
        from analizator.gui import unpack_flow

        if self.plan.vault_mount is not None:
            self.detected.setText(tr("For an encrypted case, unpack the image first inside its encrypted volume."))
            return
        archive = str(Path(self.image.text().strip()).expanduser().absolute())
        try:
            fmt = um.archive_kind(archive) if self.image.text().strip() else None
        except OSError as exc:
            self.detected.setText(printable(str(exc)))
            return
        if fmt is None:
            self.detected.setText(tr("Choose an archive (zip, gzip, xz, ...) to unpack."))
            return
        image = unpack_flow.unpack(self, archive)
        if image:
            self.image.setText(image)
            self._sniff()

    def _sniff(self) -> None:
        try:
            if fmt := um.archive_kind(self.image.text().strip()):
                self.detected.setText(tr("ARCHIVE_DETECTED").format(fmt=fmt))
                return
            kind = wp.check_image(self.image.text())
            if mem := mo.dump_kind(self.image.text().strip()):
                self.detected.setText(f"{tr('Memory dump (RAM)')}: {mo.kind_name(mem)}")
                return
            self.detected.setText(wp.FORMAT_NAMES.get(kind, kind))
        except ValueError as exc:
            self.detected.setText(printable(str(exc)))

    def check(self) -> None:
        p = self.plan
        previous = p.image
        p.source = wp.SOURCES[self.kinds.checkedId()]
        p.device, p.kind, p.memory = "", "", ""
        if p.source == "case":
            if self.existing.currentData() is None:
                raise ValueError("this case has no evidence yet")
            p.image = self.existing.currentData()
            if p.image in self.memory_evidence or mo.dump_kind(p.image):
                p.source, p.memory, p.image = wp.MEMORY, p.image, ""
                return
            p.kind = wp.check_image(p.image)
        elif p.source == "image":
            p.kind = wp.check_image(self.image.text())
            p.image = str(Path(self.image.text().strip()).expanduser().absolute())
            self.image.setText(p.image)
            if mo.dump_kind(p.image):
                p.source, p.memory, p.image, p.kind = wp.MEMORY, p.image, "", ""
                return
        else:
            p.acq_format = self.fmt.currentData()
            p.image = wp.check_device(self.device.text(), self.out.text(), p.acq_format)
            if p.vault_mount is not None:
                try:
                    p.image = case_vault.check_output(p.image, p.vault_mount)
                except ValueError as exc:
                    raise ValueError(tr(str(exc))) from None
            p.device = self.device.text().strip()
            p.e01_meta = {k: e.text().strip() for k, e in self.meta.items()} if p.acq_format == "e01" else {}
            self.out.setText(p.image)
        if p.image != previous:
            p.partition, p.volume, p.auto_partition, p.unlock, p.locked = None, 0, True, None, ""
            if p.source == "case" and self.saved_source is not None and p.image == self.saved_source[0]:
                p.partition, p.volume, p.auto_partition = self.saved_source[1], self.saved_source[2], False
        if self.memory.text().strip():
            p.memory = wp.check_memory(self.memory.text())
            self.memory.setText(p.memory)


class UnlockPage(Page):
    def __init__(self) -> None:
        super().__init__("Encryption", "A password, FileVault or BitLocker recovery key or BitLocker startup key file "
                                       "is used only with a legal basis (warrant, consent, order). The audit log "
                                       "records the basis, never the secret.")
        self.enabled = QCheckBox(tr("The evidence is encrypted (DMG, FileVault APFS or BitLocker volume)"))
        self.info = plain()
        form = QFormLayout()
        form.addRow(self.enabled)
        form.addRow(self.info)
        self.fields = UnlockFields(self, form)
        self.kind, self.secret, self.basis = self.fields.kind, self.fields.secret, self.fields.basis
        self.enabled.toggled.connect(self._toggle)
        self.body.addLayout(form)
        self.finish_layout()
        self._toggle(False)

    def _toggle(self, on: bool) -> None:
        for w in self.fields.widgets():
            w.setEnabled(on)

    def initializePage(self) -> None:  # noqa: N802 - Qt naming
        dmg = self.plan.kind == wp.ENCRYPTED
        self.enabled.setChecked(dmg or self.plan.unlock is not None or bool(self.plan.locked))
        self.enabled.setEnabled(not dmg)
        model = cast(QStandardItemModel, self.kind.model())
        for i in (1, 2):
            model.item(i).setEnabled(not dmg)  # a DMG takes its password only
        if dmg:
            self.kind.setCurrentIndex(0)
        if not self.plan.unlock:
            self.secret.clear()
            self.fields.key_id.setCurrentIndex(0)
            self.fields.key_id.setEditText(self.fields.key_id.itemText(0))
        self.fields.set_protectors(self.plan.locked)
        if self.plan.key_file is not None and self.plan.source == "case" and not dmg:
            self.info.setText(tr("The case key file is unlocked. Continue without entering a BitLocker key "
                                 "unless the selected partition has no matching saved key."))
        else:
            self.info.setText("This disk image is encrypted: its password is needed to read it." if dmg else
                              "Leave this off unless the image or a volume in it (APFS, BitLocker) is encrypted; "
                              "the next page says so when a volume is locked and lists BitLocker Identifiers.")

    def show_ids(self) -> None:
        self.enabled.setChecked(True)
        self.fields.set_protectors(self.plan.locked)
        self.info.setText(printable(f"{tr('Partition')} {self.plan.partition or 0} · {self.plan.locked}"))
        self.error.clear()

    def check(self) -> None:
        self.plan.unlock = self.fields.unlock() if self.enabled.isChecked() else None
