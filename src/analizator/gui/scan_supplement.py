"""Offer an explicit, detector-only follow-up after a complete disk scan."""
import re
from collections.abc import Iterable

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QMessageBox, QWidget

from analizator.gui.i18n import tr
from analizator.gui.jobs import detector_help
from analizator.gui.scan_progress import stage_label
from analizator.scan_scope import GROUP_LABELS, Scope, detector_group, mismatches

_SUMMARY = re.compile(r"fs_type=[a-zA-Z0-9_+-]+ artifacts=[0-9]+ errors=0 status=complete")
_FINAL = re.compile(r"fs_type=[a-zA-Z0-9_+-]+ artifacts=[0-9]+ errors=[0-9]+ status=(?:complete|partial)")


def finalized(output: Iterable[str]) -> bool:
    """A partial final result also consumes its continuation checkpoint."""
    return any(_FINAL.fullmatch(line) for line in output)


def completed(output: Iterable[str]) -> bool:
    """Exit 0 may include a partial result; require the explicit complete summary."""
    return any(_SUMMARY.fullmatch(line) for line in output)


def missing(disabled: Iterable[str], scope: Scope | None = None) -> list[str]:
    catalog = tuple(detector_help())
    omitted = set(disabled)
    if scope is not None:
        # Other operating systems can leave files on the same volume; structural
        # NTFS/APFS stages cannot examine metadata of a different filesystem.
        omitted.difference_update(name for name, why in mismatches(scope, catalog) if why in ("ntfs", "apfs"))
    return [detector for detector in catalog if detector in omitted]


def complement(detectors: Iterable[str]) -> list[str]:
    selected = set(detectors)
    return [detector for detector in detector_help() if detector not in selected]


def ask(parent: QWidget, detectors: list[str]) -> bool:
    dialog = QMessageBox(parent)
    dialog.setWindowTitle(tr("Supplementary scans"))
    dialog.setTextFormat(Qt.TextFormat.PlainText)
    dialog.setText(tr("Run a supplementary scan of the unselected stages?"))
    groups: dict[str, list[str]] = {}
    for detector in detectors:
        groups.setdefault(detector_group(detector), []).append(stage_label(detector))
    sections = [f"{tr(label)}: {', '.join(groups[key])}"
                for key, label in GROUP_LABELS.items() if key in groups]
    dialog.setInformativeText(tr("Only these detectors will run:") + "\n\n" + "\n".join(sections))
    yes = dialog.addButton(tr("Yes"), QMessageBox.ButtonRole.YesRole)
    no = dialog.addButton(tr("No"), QMessageBox.ButtonRole.NoRole)
    dialog.setDefaultButton(no)
    dialog.setEscapeButton(no)
    try:
        dialog.exec()
        return dialog.clickedButton() is yes
    finally:
        dialog.deleteLater()
