"""Read-only, offline summary of the scans reported in a case audit."""
from pathlib import Path

from PySide6.QtWidgets import QDialog, QDialogButtonBox, QPlainTextEdit, QVBoxLayout, QWidget

from analizator.case_scans import ScanRun
from analizator.cli_output import printable
from analizator.gui.case_panel import label
from analizator.gui.i18n import tr
from analizator.gui.scan_progress import stage_duration, stage_label
from analizator.timeutil import to_iso

_MODES = {"full": "Full scan", "preliminary": "Preliminary scan", "memory": "Memory scan", "deep": "DEEP SEARCH"}


def summary(run: ScanRun, tz: str | None) -> str:
    mode = tr(_MODES[run.mode])
    state_labels = {"complete": "Done", "partial": "Partial results", "failed": "failed", "cancelled": "cancelled"}
    outcome = tr(state_labels[run.status])
    return f"{mode} · {outcome} · {to_iso(run.when, tz)}"


def timing_lines(run: ScanRun) -> list[str]:
    if run.timing is None:
        return []
    total, rows = run.timing
    states = {"done": "Completed", "reused": "From checkpoint", "skipped": "Skipped",
              "active": "Interrupted", "interrupted": "Interrupted", "not_run": "Not run"}
    lines = [tr("Scan attempt time: {}").format(stage_duration(total)),
             tr("Stage times may overlap. Earlier attempts are not included.")]
    for name, state, ms in rows:
        result = tr(states[state])
        if ms is not None:
            result = f"{stage_duration(ms)} · {result}"
        elif state == "done":
            result = f"{result} · {tr('No timing available')}"
        lines.append(f"  {stage_label(name)}: {result}")
    return lines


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
        if run.warning_details:
            lines.extend(f"  • {printable(warning)}" for warning in run.warning_details)
        elif run.warnings:
            lines.append(tr("This older result did not record individual scan warnings."))
        lines.extend(timing_lines(run))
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
