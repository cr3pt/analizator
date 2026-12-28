"""Separate review list derived from the signature findings already in the case."""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel

from analizator.cli_output import printable
from analizator.gui.finding_scope import file_type_eligible
from analizator.gui.i18n import tr
from analizator.gui.incident import Row
from analizator.gui.tables import FilterTable

KINDS = {
    "extension_mismatch": "File type does not match extension",
    "disguised_executable_name": "Disguised executable name",
}
COLUMNS = [
    ("severity", "Severity"), ("finding", "Finding"), ("path", "Path"),
    ("extension", "Actual extension"), ("detected", "Detected type"), ("looks_like", "Looks like"),
    ("time", "Time"), ("detail", "Detail"),
]


def _value(value: object) -> str:
    return printable(value[:96]) if isinstance(value, str) else ""


class FileTypeFindings(FilterTable):
    def __init__(self) -> None:
        super().__init__(COLUMNS, split_header=True)
        self.view.setColumnHidden(len(COLUMNS) - 1, True)
        self.view.horizontalHeader().setStretchLastSection(False)
        for column, width in enumerate((90, 260, 305, 110, 125, 125, 225)):
            self.view.setColumnWidth(column, width)
        description = QLabel(tr("These findings flag discrepancies, not a verdict about the file or an engine's coverage."))
        description.setTextFormat(Qt.TextFormat.PlainText)
        description.setWordWrap(True)
        self.box.insertWidget(0, description)

    def refresh(self, artifacts: list[Row]) -> None:
        rows = []
        for art in artifacts:
            if not file_type_eligible(art):
                continue
            extension, detected, disguise = art.get("_file_type") or ("", "", "")
            rows.append({**art, "finding": tr(KINDS[art["kind"]]), "extension": _value(extension),
                         "detected": _value(detected), "looks_like": _value(disguise)})
        self.set_rows(rows)
