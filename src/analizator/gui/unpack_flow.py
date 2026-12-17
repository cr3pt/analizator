# FILE: src/analizator/gui/unpack_flow.py
"""Unpacking an archived image from the GUI (T-048): ask, ask for a password, run `unpack`.

The archive is unpacked next to itself by the CLI command (worker in the sandbox, manifest with
hashes); the image found among the unpacked files is returned so the caller can open or add it.
"""
from collections.abc import Callable
from pathlib import Path

from PySide6.QtWidgets import QInputDialog, QLineEdit, QMessageBox, QWidget

from analizator.gui import jobs, runner
from analizator.gui import unpack_model as um
from analizator.gui.i18n import tr
from analizator.private_output import unpack_folder

RunJob = Callable[[jobs.Job], tuple[int, list[str]]]
AskPassword = Callable[[str], str | None]


def ask_password(parent: QWidget, reason: str) -> str | None:
    text, ok = QInputDialog.getText(parent, tr("Archive password"), reason, QLineEdit.EchoMode.Password)
    return text if ok and text else None


def confirm(parent: QWidget, archive: str, fmt: str) -> bool:
    folder = str(unpack_folder(archive))
    text = tr("UNPACK_CONFIRM").format(name=Path(archive).name, fmt=fmt, folder=folder)
    ans = QMessageBox.question(parent, tr("Unpack archive"), text)
    return ans == QMessageBox.StandardButton.Yes


def unpack(parent: QWidget, archive: str, run: RunJob | None = None,
           ask: AskPassword | None = None) -> str | None:
    """Unpack `archive`; returns the image to open (None when cancelled or nothing usable was unpacked)."""
    run = run or (lambda job: runner.run_job(parent, job))
    ask = ask or (lambda reason: ask_password(parent, reason))
    password = None
    if um.zip_encrypted(archive):
        password = ask(tr("The archive is encrypted. Password:"))
        if password is None:
            return None
    while True:
        code, output = run(jobs.unpack_job(archive, password))
        if code == 0:
            break
        problem = um.password_problem(output)
        if problem is None:
            return None  # the job dialog already showed why
        password = ask(tr("Wrong password. Try again:") if problem == "wrong-password"
                       else tr("The archive is encrypted. Password:"))
        if password is None:
            return None
    image = um.unpacked_image(archive)
    if image is None:
        QMessageBox.warning(parent, tr("Unpack archive"), tr("No disk image was unpacked from the archive."))
    return image
