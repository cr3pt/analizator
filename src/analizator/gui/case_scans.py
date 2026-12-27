"""Read-only, offline summary of the scans reported in a case audit."""
from pathlib import Path

from PySide6.QtWidgets import QDialog, QDialogButtonBox, QPlainTextEdit, QVBoxLayout, QWidget

from analizator.case_scans import ScanRun
from analizator.cli_output import printable
from analizator.gui.case_panel import label
from analizator.gui.i18n import tr
from analizator.timeutil import to_iso

_MODES = {"full": "Full scan", "preliminary": "Preliminary scan", "memory": "Memory scan"}


def summary(run: ScanRun, tz: str | None) -> str:
    mode = tr(_MODES[run.mode])
    outcome = tr("Done") if run.status == "complete" else tr("Partial results")
    return f"{mode} · {outcome} · {to_iso(run.when, tz)}"


def show(parent: QWidget, history: tuple[ScanRun, ...], verified: bool, tz: str | None) -> None:
    dialog = QDialog(parent)
    dialog.setWindowTitle(tr("Saved scans"))
    dialog.resize(780, 500)
    box = QVBoxLayout(dialog)
    box.addWidget(label(tr("This history never opens media or starts a scan.")))
    text = QPlainTextEdit()
    text.setReadOnly(True)
    rows = []
    for run in history:
        name = Path(run.path).name or run.path
        lines = [summary(run, tz), printable(name[:1024])]
        if run.partition is not None:
            lines.append(f"{tr('Partition')}: {run.partition} · {tr('Volume')}: {run.volume}")
            if run.shadow is not None:
                lines.append(f"VSS: {run.shadow}")
            if run.snapshot:
                lines.append(f"{tr('Snapshot')}: {printable(run.snapshot)}")
        if run.detectors:
            lines.append(f"{tr('Detectors')}: {', '.join(run.detectors)}")
        if run.artifacts is not None or run.warnings is not None:
            counts = ((tr("Artifacts"), run.artifacts), (tr("Warnings"), run.warnings))
            lines.append(" · ".join(f"{key}: {value}" for key, value in counts if value is not None))
        rows.append("\n".join(lines))
    if not verified:
        rows.append(tr("Scan history is unavailable: the case audit could not be verified."))
    elif not history:
        rows.append(tr("No completed scans were found in the case audit."))
    text.setPlainText("\n\n".join(rows))
    box.addWidget(text)
    buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
    buttons.rejected.connect(dialog.reject)
    box.addWidget(buttons)
    try:
        dialog.exec()
    finally:
        dialog.deleteLater()
