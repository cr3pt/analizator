"""Offer an explicit, detector-only follow-up after a complete disk scan."""
import re
from collections.abc import Iterable

from PySide6.QtWidgets import QMessageBox, QWidget

from analizator.gui.i18n import tr
from analizator.gui.jobs import detector_help
from analizator.gui.scan_progress import stage_label

_SUMMARY = re.compile(r"fs_type=[a-zA-Z0-9_+-]+ artifacts=[0-9]+ errors=0 status=complete")


def completed(output: Iterable[str]) -> bool:
    """Exit 0 may include a partial result; require the explicit complete summary."""
    return any(_SUMMARY.fullmatch(line) for line in output)


def missing(disabled: Iterable[str]) -> list[str]:
    omitted = set(disabled)
    return [detector for detector in detector_help() if detector in omitted]


def complement(detectors: Iterable[str]) -> list[str]:
    selected = set(detectors)
    return [detector for detector in detector_help() if detector not in selected]


def ask(parent: QWidget, detectors: list[str]) -> bool:
    dialog = QMessageBox(parent)
    dialog.setWindowTitle(tr("Supplementary scans"))
    dialog.setText(tr("Run a supplementary scan of the unselected stages?"))
    dialog.setInformativeText(tr("Only these detectors will run:") + "\n" +
                              ", ".join(stage_label(name) for name in detectors))
    yes = dialog.addButton(tr("Yes"), QMessageBox.ButtonRole.YesRole)
    no = dialog.addButton(tr("No"), QMessageBox.ButtonRole.NoRole)
    dialog.setDefaultButton(no)
    dialog.setEscapeButton(no)
    try:
        dialog.exec()
        return dialog.clickedButton() is yes
    finally:
        dialog.deleteLater()
