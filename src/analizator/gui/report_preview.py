"""Private in-app preview of report scope and representative content, before writing."""
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QPlainTextEdit,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from analizator.casedb import CaseDB
from analizator.cli_output import printable
from analizator.gui.case_panel import label
from analizator.gui.i18n import tr

DEFAULT_MAX_ROWS = 10_000
WARNING = ("This is a sample, not the full output or redaction. A report can contain personal data, "
           "full local paths (including in audit entries), notes, conclusions and artifact details. "
           "Saving writes a local file and sends nothing. The report uses the case's current state.")


@dataclass(frozen=True)
class ReportOptions:
    max_rows: int = DEFAULT_MAX_ROWS
    include_llm: bool = False


class ReportPreview(QDialog):
    def __init__(self, parent: QWidget, snapshot: dict[str, Any], out: str, tz: str | None) -> None:
        super().__init__(parent)
        self.snapshot = snapshot
        self.setWindowTitle(tr("Review report before saving"))
        self.resize(680, 540)
        box = QVBoxLayout(self)
        box.addWidget(label(tr("Full case report (ignores table filters)"), "heading"))
        box.addWidget(label(tr("Destination: {}").format(printable(out))))
        box.addWidget(label(tr("Report format: {} · time zone: {}").format(
            {".pdf": "PDF", ".json": "JSON"}.get(Path(out).suffix.lower(), "HTML"), tz or "UTC")))
        warning = tr("REPORT_PREVIEW_WARNING")
        box.addWidget(label(WARNING if warning == "REPORT_PREVIEW_WARNING" else warning))
        form = QFormLayout()
        self.rows = QSpinBox()
        self.rows.setRange(1, 100_000)
        self.rows.setValue(DEFAULT_MAX_ROWS)
        form.addRow(label(tr("Artifact row limit")), self.rows)
        self.include_llm = QCheckBox(tr("Include stored LLM answers"))
        self.include_llm.setToolTip(tr("LLM_REPORT_QUESTION"))
        self.include_llm.setEnabled(snapshot["counts"]["llm"] > 0)
        form.addRow(self.include_llm)
        box.addLayout(form)
        self.body = QPlainTextEdit()
        self.body.setReadOnly(True)
        box.addWidget(self.body, 1)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        save = buttons.button(QDialogButtonBox.StandardButton.Save)
        save.setAutoDefault(False)
        save.setDefault(False)
        cancel = buttons.button(QDialogButtonBox.StandardButton.Cancel)
        cancel.setDefault(True)
        cancel.setFocus()
        box.addWidget(buttons)
        self.rows.valueChanged.connect(self.render)
        self.include_llm.toggled.connect(self.render)
        self.render()

    def options(self) -> ReportOptions:
        return ReportOptions(self.rows.value(), self.include_llm.isEnabled() and self.include_llm.isChecked())

    def render(self) -> None:
        sample = self.snapshot
        options, counts = self.options(), sample["counts"]
        lines = [
            tr("Artifact rows: {} of {}. Summary counts still cover the whole case.").format(
                min(options.max_rows, counts["artifacts"]), counts["artifacts"]),
            tr("Evidence paths: {} · Notes: {} · Examiner conclusions: {} · Tags: {} · Bookmarks: {}").format(
                counts["evidence"], counts["notes"] - counts["conclusions"], counts["conclusions"],
                counts["tag_links"], counts["bookmarks"]),
            tr("Stored LLM answers to include: {}").format(counts["llm"] if options.include_llm else 0),
            "", tr("Evidence paths (sample)"),
            *(f"#{r['id']}: {printable(r['path'])}" for r in sample["evidence"]),
            "", tr("Artifact source paths (sample)"),
            *(f"#{r['id']}: {printable(r['path'])}" for r in sample["artifacts"][:options.max_rows]),
            "", tr("Notes and conclusions (sample)"),
        ]
        for row in sample["notes"]:
            lines.append(f"#{row['id']} · {printable(row['author'])}: {printable(row['body'])}")
            if row["limitations"] is not None:
                lines.append(tr("Limitations: {}").format(printable(row["limitations"])))
        self.body.setPlainText("\n".join(lines))


def review_report(parent: QWidget, db_path: Path, out: str, tz: str | None) -> ReportOptions | None:
    with closing(CaseDB(str(db_path), readonly=True)) as db:
        snapshot = db.report_preview()
    dialog = ReportPreview(parent, snapshot, out, tz)
    try:
        return dialog.options() if dialog.exec() == QDialog.DialogCode.Accepted else None
    finally:
        dialog.deleteLater()
