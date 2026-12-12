# FILE: src/analizator/gui/dialogs.py
"""Small dialog helpers (T-040b).

File pickers never use the native macOS panel: NSOpenPanel shows Quick Look previews and thumbnails
of the files it lists, and evidence must not be rendered by system components (SPEC 4.1).
"""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMessageBox,
    QVBoxLayout,
    QWidget,
)

from analizator.commands_fs import printable
from analizator.gui.jobs import Unlock

_OPTS = QFileDialog.Option.DontUseNativeDialog


def pick_open(parent: QWidget, title: str, filters: str = "") -> str:
    path, _ = QFileDialog.getOpenFileName(parent, title, "", filters, options=_OPTS)
    return path


def pick_save(parent: QWidget, title: str, filters: str = "") -> str:
    path, _ = QFileDialog.getSaveFileName(parent, title, "", filters, options=_OPTS)
    return path


def pick_dir(parent: QWidget, title: str) -> str:
    return QFileDialog.getExistingDirectory(parent, title, "", _OPTS | QFileDialog.Option.ShowDirsOnly)


def ask_text(parent: QWidget, title: str, label: str, default: str = "") -> str | None:
    text, ok = QInputDialog.getText(parent, title, label, text=default)
    return text if ok else None


def message(parent: QWidget, text: str, warning: bool = True) -> None:
    box = QMessageBox(parent)
    box.setIcon(QMessageBox.Icon.Warning if warning else QMessageBox.Icon.Information)
    box.setWindowTitle("analizator")
    box.setTextFormat(Qt.TextFormat.PlainText)
    box.setText(printable(text).replace("\\u000a", "\n"))
    box.exec()


LOCKED_HINTS = ("a password is needed", "wrong password", "encrypted and locked")


def is_locked_error(text: str) -> bool:
    return any(h in text for h in LOCKED_HINTS)


class UnlockDialog(QDialog):
    """Password or recovery key plus the legal basis that the audit log records (never the secret)."""

    def __init__(self, parent: QWidget | None, target: str, reason: str = "") -> None:
        super().__init__(parent)
        self.setWindowTitle("Unlock encrypted evidence")
        info = QLabel(printable(f"{target}\n{reason}".strip()))
        info.setTextFormat(Qt.TextFormat.PlainText)
        info.setWordWrap(True)
        self.secret = QLineEdit()
        self.secret.setEchoMode(QLineEdit.EchoMode.Password)
        self.recovery = QCheckBox("FileVault recovery key (APFS volume)")
        self.basis = QLineEdit()
        self.basis.setPlaceholderText("warrant / consent / order number")
        form = QFormLayout()
        form.addRow("Password / key", self.secret)
        form.addRow("", self.recovery)
        form.addRow("Legal basis", self.basis)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        lay = QVBoxLayout(self)
        lay.addWidget(info)
        lay.addLayout(form)
        lay.addWidget(buttons)

    def unlock(self) -> Unlock:
        """Raises ValueError for an empty secret or legal basis."""
        return Unlock("recovery" if self.recovery.isChecked() else "password", self.secret.text(), self.basis.text())


def ask_unlock(parent: QWidget | None, target: str, reason: str = "") -> Unlock | None:
    while True:
        dlg = UnlockDialog(parent, target, reason)
        if not dlg.exec():
            return None
        try:
            return dlg.unlock()
        except ValueError as exc:
            reason = str(exc)
