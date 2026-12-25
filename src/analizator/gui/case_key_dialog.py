"""Hidden-entry passphrase prompts for the dedicated file in a case."""
import os
from pathlib import Path

from PySide6.QtWidgets import QWidget

from analizator.gui.case_key_file import NAME, CaseKeyFile, KeyFileAuthenticationError
from analizator.gui.dialogs import ask_text, message
from analizator.gui.i18n import tr

_MAX_ATTEMPTS = 3
_FAILURE = "Cannot unlock or create the key file. Check the password and file. No keys were changed."


def _unlock(parent: QWidget, directory: Path) -> CaseKeyFile | None:
    for attempt in range(1, _MAX_ATTEMPTS + 1):
        label = tr("Password for the encrypted key file:")
        if attempt > 1:
            label = tr("Could not unlock the key file. Check the password and try again.") + "\n" + label
        label += "\n" + tr("Attempt {attempt} of {total}").format(attempt=attempt, total=_MAX_ATTEMPTS)
        password = ask_text(parent, tr("Unlock case key file"), label, password=True)
        if password is None:
            return None
        try:
            return CaseKeyFile.open(directory, password)
        except KeyFileAuthenticationError:
            continue
        except Exception:  # noqa: BLE001 - never show password material or backend details
            break
    message(parent, tr(_FAILURE))
    return None


def open_case_keys(parent: QWidget, directory: Path, *, allow_create: bool = False) -> CaseKeyFile | None:
    if os.path.lexists(directory / NAME):
        return _unlock(parent, directory)
    if not allow_create:
        return None
    password = ask_text(parent, tr("Create encrypted key file"), tr("Set a key-file password (at least 16 characters):"),
                        password=True)
    if password is None:
        return None
    confirmation = ask_text(parent, tr("Create encrypted key file"), tr("Repeat the key-file password:"),
                            password=True)
    if confirmation is None:
        return None
    if confirmation != password:
        message(parent, tr("The key-file passwords do not match. Nothing was saved."))
        return None
    try:
        return CaseKeyFile.create(directory, password)
    except Exception:  # noqa: BLE001 - never show password material or backend details
        message(parent, tr(_FAILURE))
        return None
