"""Inspect a provisional result as plain structured data and edit its case-local draft."""
from dataclasses import replace
from typing import Any

from PySide6.QtWidgets import QCheckBox, QDialogButtonBox, QPlainTextEdit

from analizator.gui.case_panel import label
from analizator.gui.cell_dialog import CellDialog
from analizator.gui.i18n import tr
from analizator.live_review import NOTE_LIMIT, Review

COLUMNS = [("severity", "Severity"), ("module", "Module"), ("kind", "Kind"),
           ("path", "Path"), ("summary", "Finding"), ("detail", "Detail")]


class LiveReviewDialog(CellDialog):
    def __init__(self, row: dict[str, Any], draft: Review, parent, *, show_file=None) -> None:
        super().__init__(row, "detail", COLUMNS, show_file=show_file, parent=parent)
        self.setWindowTitle(tr("Live finding details"))
        layout = self.layout()
        self.body = QPlainTextEdit()
        self.body.setPlainText(draft.note)
        self.body.setPlaceholderText(tr("Your note"))
        self.body.setMaximumHeight(110)
        self.important = QCheckBox(tr("Important"))
        self.important.setChecked(draft.important)
        self.for_export = QCheckBox(tr("For export"))
        self.for_export.setChecked(draft.export)
        self.limit = label()
        for widget in (label(tr("Preview of selected fields. Annotations attach only after this result is saved.")),
                       self.body, self.important, self.for_export, self.limit):
            layout.insertWidget(layout.count() - 1, widget)
        buttons = self.findChild(QDialogButtonBox)
        self.save = buttons.addButton(tr("Save review"), QDialogButtonBox.ButtonRole.AcceptRole)
        self.save.clicked.connect(self.accept)
        self.body.textChanged.connect(self._validate)
        self._validate()
        self.resize(800, 700)
        self.draft = draft

    def _show_file(self, show_file) -> None:
        if not show_file():
            self.note.setText(tr("The file is not in the opened volume."))
            self.note.setVisible(True)

    def _validate(self) -> None:
        text = self.body.toPlainText()
        valid = len(text) <= NOTE_LIMIT and all(ord(c) >= 32 or c in "\t\n" for c in text)
        self.save.setEnabled(valid)
        self.limit.setText("" if valid else tr("The note is too long or contains control characters."))

    def result_draft(self) -> Review:
        return replace(self.draft, note=self.body.toPlainText(), important=self.important.isChecked(),
                       export=self.for_export.isChecked())
