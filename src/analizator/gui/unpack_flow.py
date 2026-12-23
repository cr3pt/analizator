# FILE: src/analizator/gui/unpack_flow.py
"""Unpacking an archived image from the GUI (T-048): ask, ask for a password, run `unpack`.

The archive is unpacked next to itself by the CLI command (worker in the sandbox, manifest with
hashes); the image found among the unpacked files is returned so the caller can open or add it.
"""
import secrets
from collections.abc import Callable
from pathlib import Path

from PySide6.QtWidgets import QMessageBox, QWidget

from analizator.gui import jobs, runner
from analizator.gui import unpack_model as um
from analizator.gui.dialogs import ask_text, ask_yes
from analizator.gui.i18n import tr
from analizator.private_output import unpack_folder

RunJob = Callable[[jobs.Job], tuple[int, list[str]]]
AskPassword = Callable[[str], str | None]


def ask_password(parent: QWidget, reason: str) -> str | None:
    return ask_text(parent, tr("Archive password"), reason, password=True) or None


def confirm(parent: QWidget, archive: str, fmt: str) -> bool:
    folder = str(unpack_folder(archive))
    text = tr("UNPACK_CONFIRM").format(name=Path(archive).name, fmt=fmt, folder=folder)
    return ask_yes(parent, tr("Unpack archive"), text)  # plain text: the name can come from evidence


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
        token = secrets.token_hex(16)
        code, output = run(jobs.unpack_job(archive, password, result_token=token))
        if code == 0:
            break
        problem = um.password_problem(output)
        if problem is None:
            return None  # the job dialog already showed why
        password = ask(tr("Wrong password. Try again:") if problem == "wrong-password"
                       else tr("The archive is encrypted. Password:"))
        if password is None:
            return None
    image, partial = um.current_result(archive, output, token)
    if image is not None and partial and not ask_yes(
        parent, tr("Unpack archive"), tr("Unpacking was partial. Open the selected image anyway?")
    ):
        return None
    if image is None:
        QMessageBox.warning(parent, tr("Unpack archive"), tr("No disk image was unpacked from the archive."))
    return image
