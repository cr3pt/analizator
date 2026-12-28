"""One pre-scan decision covering every selected detector from another platform."""
from dataclasses import replace

from PySide6.QtWidgets import QDialog, QDialogButtonBox, QPlainTextEdit, QVBoxLayout, QWidget

from analizator.gui.case_panel import label
from analizator.gui.i18n import tr
from analizator.gui.jobs import detector_help
from analizator.gui.scan_options import ScanOptions
from analizator.gui.scan_progress import stage_label
from analizator.scan_scope import Scope, mismatches

_FAMILIES = {"macos": "macOS", "windows": "Windows", "linux": "Linux", "unix": "Linux/macOS",
             "ntfs": "NTFS", "apfs": "APFS"}


def _prompt(parent: QWidget, scope: Scope, flagged: list[tuple[str, str]], can_skip: bool) -> int:
    dialog = QDialog(parent)
    dialog.setWindowTitle(tr("Detectors from another system"))
    dialog.resize(600, 400)
    layout = QVBoxLayout(dialog)
    layout.addWidget(label(tr("Selected volume: {platform} · {filesystem}").format(
        platform=_FAMILIES.get(scope.platform, tr("system not identified")),
        filesystem=scope.fs_type.upper())))
    layout.addWidget(label(tr("The following stages usually do not apply to this volume. "
                              "Run them anyway?")))
    details = QPlainTextEdit()
    details.setReadOnly(True)
    names = [(f"{stage_label(name)} ({name})" if stage_label(name) != name else name, family)
             for name, family in flagged]
    details.setPlainText("\n".join(f"{name}  ·  {_FAMILIES[family]}" for name, family in names))
    layout.addWidget(details, 1)
    if not can_skip:
        layout.addWidget(label(tr("Skipping these stages would leave nothing to scan.")))
    buttons = QDialogButtonBox()
    yes = buttons.addButton(tr("Yes, scan anyway"), QDialogButtonBox.ButtonRole.YesRole)
    no = buttons.addButton(tr("No, skip listed stages"), QDialogButtonBox.ButtonRole.NoRole)
    back = buttons.addButton(tr("Back to scan settings"), QDialogButtonBox.ButtonRole.RejectRole)
    yes.clicked.connect(dialog.accept)
    no.clicked.connect(lambda: dialog.done(2))
    no.setEnabled(can_skip)
    back.clicked.connect(dialog.reject)
    back.setDefault(True)
    back.setFocus()
    layout.addWidget(buttons)
    try:
        return dialog.exec()
    finally:
        dialog.deleteLater()


def review(parent: QWidget, scope: Scope | None, options: ScanOptions) -> ScanOptions | None:
    if scope is None:
        return options
    configured = tuple(detector_help())
    disabled = set(options.disabled)
    flagged = mismatches(scope, (name for name in configured if name not in disabled))
    if not flagged:
        return options
    skip = disabled | {name for name, _ in flagged}
    can_skip = bool(set(configured) - skip or options.hashdb or options.yara or options.clamav)
    choice = _prompt(parent, scope, flagged, can_skip)
    if choice == QDialog.DialogCode.Accepted:
        return options
    if choice == 2 and can_skip:
        return replace(options, disabled=tuple(name for name in configured if name in skip))
    return None
