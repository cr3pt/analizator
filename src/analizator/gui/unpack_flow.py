# FILE: src/analizator/gui/unpack_flow.py
"""Unpacking an archived image from the GUI (T-048): ask, ask for a password, run `unpack`.

The CLI unpacks the archive in the sandbox. On Windows the examiner selects an existing local
NTFS folder. The image reported by the current invocation is returned for opening or adding.
"""
import secrets
from collections.abc import Callable
from pathlib import Path
from sys import platform

from PySide6.QtWidgets import QMessageBox, QWidget

from analizator.gui import jobs, runner
from analizator.gui import unpack_model as um
from analizator.gui.dialogs import ask_text, ask_yes, pick_dir
from analizator.gui.i18n import tr
from analizator.private_output import unpack_folder

RunJob = Callable[[jobs.Job], tuple[int, list[str]]]
AskPassword = Callable[[str], str | None]


def ask_password(parent: QWidget, reason: str) -> str | None:
    return ask_text(parent, tr("Archive password"), reason, password=True) or None


def confirm(parent: QWidget, archive: str, fmt: str) -> bool:
    key = "UNPACK_CONFIRM_WINDOWS" if platform == "win32" else "UNPACK_CONFIRM"
    text = tr(key).format(name=Path(archive).name, fmt=fmt, folder=unpack_folder(archive))
    return ask_yes(parent, tr("Unpack archive"), text)  # plain text: the name can come from evidence


def choose_output(parent: QWidget, archive: str) -> str | None:
    """The CLI remains responsible for validating the selected destination."""
    folder = pick_dir(
        parent, tr("Choose a local NTFS folder for unpacking"), str(unpack_folder(archive))
    )
    return str(Path(folder).absolute()) if folder else None


def unpack(parent: QWidget, archive: str, run: RunJob | None = None,
           ask: AskPassword | None = None) -> str | None:
    """Unpack `archive`; returns the image to open (None when cancelled or nothing usable was unpacked)."""
    run = run or (lambda job: runner.run_job(parent, job))
    ask = ask or (lambda reason: ask_password(parent, reason))
    out_dir = None
    if platform == "win32" and parent is not None:
        out_dir = choose_output(parent, archive)
        if out_dir is None:
            return None
    password = None
    if um.zip_encrypted(archive):
        password = ask(tr("The archive is encrypted. Password:"))
        if password is None:
            return None
    while True:
        token = secrets.token_hex(16)
        code, output = run(jobs.unpack_job(archive, password, result_token=token, out_dir=out_dir))
        if code == 0:
            break
        if code == runner.CANCELLED:
            return None
        if out_dir is not None and um.destination_rejected(output, token):
            if not ask_yes(parent, tr("Unpack archive"), tr("UNPACK_RETRY_DESTINATION")):
                return None
            out_dir = choose_output(parent, archive)
            if out_dir is None:
                return None
            continue
        problem = um.password_problem(output)
        if problem is None:
            return None  # the job dialog already showed why
        password = ask(tr("Wrong password. Try again:") if problem == "wrong-password"
                       else tr("The archive is encrypted. Password:"))
        if password is None:
            return None
    image, partial = um.current_result(archive, output, token, out_dir=out_dir)
    if image is not None and partial and not ask_yes(
        parent, tr("Unpack archive"), tr("Unpacking was partial. Open the selected image anyway?")
    ):
        return None
    if image is None:
        QMessageBox.warning(parent, tr("Unpack archive"), tr("No disk image was unpacked from the archive."))
    return image
