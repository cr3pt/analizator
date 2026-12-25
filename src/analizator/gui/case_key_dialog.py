"""Hidden-entry passphrase prompts for the dedicated file in a case."""
import os
from pathlib import Path

from PySide6.QtWidgets import QWidget

from analizator.gui.case_key_file import NAME, CaseKeyFile
from analizator.gui.dialogs import ask_text, message
from analizator.gui.i18n import tr


def open_case_keys(parent: QWidget, directory: Path, *, allow_create: bool = False) -> CaseKeyFile | None:
    exists = os.path.lexists(directory / NAME)
    if not exists and not allow_create:
        return None
    if exists:
        password = ask_text(parent, tr("Unlock case key file"), tr("Password for the encrypted key file:"),
                            password=True)
    else:
        password = ask_text(parent, tr("Create encrypted key file"), tr("Set a key-file password (at least 16 characters):"),
                            password=True)
        if password is not None:
            confirmation = ask_text(parent, tr("Create encrypted key file"), tr("Repeat the key-file password:"),
                                    password=True)
            if confirmation is None:
                return None
            if confirmation != password:
                message(parent, tr("The key-file passwords do not match. Nothing was saved."))
                return None
    if password is None:
        return None
    try:
        return CaseKeyFile.open(directory, password) if exists else CaseKeyFile.create(directory, password)
    except Exception:  # noqa: BLE001 - never show password material or backend details
        message(parent, tr("Cannot unlock or create the key file. Check the password and file. No keys were changed."))
        return None
