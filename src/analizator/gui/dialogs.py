# FILE: src/analizator/gui/dialogs.py
"""Small dialog helpers (T-040b).

File pickers never use the native panels: NSOpenPanel (macOS) shows Quick Look previews and the
Windows shell dialog runs thumbnail and icon handlers on the files it lists, and evidence must not be
rendered by system components (SPEC 4.1). Each picker starts in the last folder used (home at first).
"""
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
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
from analizator.gui.i18n import tr
from analizator.gui.jobs import Unlock
from analizator.gui.unlock_fields import UnlockFields
from analizator.gui.wizard_plan import existing_ancestor

_OPTS = QFileDialog.Option.DontUseNativeDialog
_last = {"dir": ""}


def _start(start: str) -> str:
    for cand in (start, _last["dir"]):
        if cand.strip() and (base := existing_ancestor(cand.strip())) is not None:
            return str(base if base.is_dir() else base.parent)
    return str(Path.home())


def _remember(path: str, is_dir: bool = False) -> str:
    if path:
        _last["dir"] = path if is_dir else str(Path(path).parent)
    return path


def pick_open(parent: QWidget, title: str, filters: str = "", start: str = "") -> str:
    path, _ = QFileDialog.getOpenFileName(parent, title, _start(start), filters, options=_OPTS)
    return _remember(path)


def pick_save(parent: QWidget, title: str, filters: str = "", start: str = "") -> str:
    path, _ = QFileDialog.getSaveFileName(parent, title, _start(start), filters, options=_OPTS)
    return _remember(path)


def pick_dir(parent: QWidget, title: str, start: str = "") -> str:
    path = QFileDialog.getExistingDirectory(parent, title, _start(start), _OPTS | QFileDialog.Option.ShowDirsOnly)
    return _remember(path, is_dir=True)


def ask_text(parent: QWidget, title: str, label: str, default: str = "", password: bool = False) -> str | None:
    """QInputDialog.getText shows its label as AutoText; labels can hold evidence paths, which Qt
    would render as rich text (and load <img> sources from host or UNC paths)."""
    dlg = QInputDialog(parent)
    dlg.setWindowTitle(title)
    dlg.setLabelText(" ")
    dlg.setTextValue(default)
    if password:
        dlg.setTextEchoMode(QLineEdit.EchoMode.Password)
    for lbl in dlg.findChildren(QLabel):
        lbl.setTextFormat(Qt.TextFormat.PlainText)
    dlg.setLabelText(label)
    try:
        return dlg.textValue() if dlg.exec() else None
    finally:
        if password:
            dlg.setTextValue("")
        dlg.deleteLater()


def message(parent: QWidget, text: str, warning: bool = True) -> None:
    box = QMessageBox(parent)
    box.setIcon(QMessageBox.Icon.Warning if warning else QMessageBox.Icon.Information)
    box.setWindowTitle("analizator")
    box.setTextFormat(Qt.TextFormat.PlainText)
    box.setText(printable(text).replace("\\u000a", "\n"))
    box.exec()


def ask_yes(parent: QWidget, title: str, text: str) -> bool:
    box = QMessageBox(QMessageBox.Icon.Question, title, "",
                      QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, parent)
    box.setTextFormat(Qt.TextFormat.PlainText)
    box.setText(printable(text).replace("\\u000a", "\n"))
    box.setDefaultButton(QMessageBox.StandardButton.Yes)
    return box.exec() == QMessageBox.StandardButton.Yes


LOCKED_HINTS = ("a password is needed", "wrong password", "encrypted and locked", "BitLocker volume is locked",
                "wrong recovery password", "wrong startup key", "no matching", "LUKS volume is locked",
                "VeraCrypt volume is locked")


def is_locked_error(text: str) -> bool:
    return any(h in text for h in LOCKED_HINTS)


class UnlockDialog(QDialog):
    """Password, recovery key or .BEK file plus the legal basis that the audit log records (never the
    secret); a locked BitLocker volume's Identifiers are offered for the key (T-058f)."""

    def __init__(self, parent: QWidget | None, target: str, reason: str = "") -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("Unlock encrypted evidence"))
        info = QLabel(printable(f"{target}\n{reason}".strip()))
        info.setTextFormat(Qt.TextFormat.PlainText)
        info.setWordWrap(True)
        form = QFormLayout()
        self.fields = UnlockFields(self, form)
        self.fields.set_protectors(reason)
        self.secret, self.basis = self.fields.secret, self.fields.basis
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        lay = QVBoxLayout(self)
        lay.addWidget(info)
        lay.addLayout(form)
        lay.addWidget(buttons)

    def unlock(self) -> Unlock:
        """Raises ValueError for an empty secret or legal basis."""
        return self.fields.unlock()


def ask_unlock(parent: QWidget | None, target: str, reason: str = "") -> Unlock | None:
    while True:
        dlg = UnlockDialog(parent, target, reason)
        if not dlg.exec():
            return None
        try:
            return dlg.unlock()
        except ValueError as exc:
            reason = str(exc)
