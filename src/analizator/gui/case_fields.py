# FILE: src/analizator/gui/case_fields.py
"""Where a new case goes: a parent folder (folder picker) plus a case name, on every OS.

A save-file dialog for a directory confused examiners (its Save button stays disabled until a file
name is typed), so the folder and the name are separate fields and the final path is shown live.
"""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from analizator.commands_fs import printable
from analizator.gui import jobs
from analizator.gui import wizard_plan as wp
from analizator.gui.dialogs import pick_dir
from analizator.gui.i18n import tr


class NewCaseFields(QWidget):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.location = QLineEdit(str(wp.default_case_root()))
        self.name = QLineEdit(wp.default_case_name())
        self.preview = QLabel()
        self.preview.setTextFormat(Qt.TextFormat.PlainText)
        self.preview.setWordWrap(True)
        browse = QPushButton(tr("Choose folder..."))
        browse.clicked.connect(self.browse)
        row = QHBoxLayout()
        row.setContentsMargins(0, 0, 0, 0)
        row.addWidget(self.location, 1)
        row.addWidget(browse)
        form = QFormLayout(self)
        form.setContentsMargins(0, 0, 0, 0)
        form.addRow(tr("Save in folder"), row)
        form.addRow(tr("Case name"), self.name)
        form.addRow(tr("Case directory"), self.preview)
        self.location.textChanged.connect(self._update)
        self.name.textChanged.connect(self._update)
        self._update()

    def browse(self) -> None:
        if path := pick_dir(self, "Folder that will hold the new case", self.location.text()):
            self.location.setText(path)

    def path(self) -> str:
        """Case directory with .noindex; ValueError says which field to fix."""
        return jobs.case_dir(wp.new_case_path(self.location.text(), self.name.text()))

    def _update(self) -> None:
        try:
            text = self.path()
        except ValueError as exc:
            text = str(exc)
        self.preview.setText(printable(text))


class NewCaseDialog(QDialog):
    def __init__(self, parent: QWidget | None) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("New case"))
        self.fields = NewCaseFields()
        self.error = QLabel()
        self.error.setTextFormat(Qt.TextFormat.PlainText)
        self.error.setProperty("role", "error")
        self.error.setWordWrap(True)
        self.result_path = ""
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.button(QDialogButtonBox.StandardButton.Ok).setText(tr("Create case"))
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        lay = QVBoxLayout(self)
        lay.addWidget(self.fields)
        lay.addWidget(self.error)
        lay.addWidget(buttons)
        self.resize(560, self.sizeHint().height())

    def accept(self) -> None:
        try:
            self.result_path = wp.check_case(self.fields.path(), new=True)
        except ValueError as exc:
            self.error.setText(printable(str(exc)))
            return
        super().accept()


def ask_new_case(parent: QWidget | None) -> str | None:
    dlg = NewCaseDialog(parent)
    return dlg.result_path if dlg.exec() else None
