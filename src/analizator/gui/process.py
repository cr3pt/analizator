"""One launch policy for foreground and background CLI jobs."""
import os
from pathlib import Path

from PySide6.QtCore import QProcess, QProcessEnvironment

from analizator.gui.diagnostic_log import connect_log
from analizator.gui.jobs import Job
from analizator.rules.store import DATA_ENV, data_dir

# Keep settings needed by the OS, locale, certificates and per-user application data.
# Job-specific secrets are injected separately, never inherited by unrelated jobs.
_KEEP = ("HOME", "USER", "LOGNAME", "LANG", "LANGUAGE", "TZ", "USERPROFILE", "USERNAME",
         "SYSTEMROOT", "WINDIR", "COMSPEC", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA",
         "TMP", "TEMP", "TMPDIR", "XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME",
         "SSL_CERT_FILE", "SSL_CERT_DIR", "ANALIZATOR_LANG")


def start_job(proc: QProcess, job: Job) -> None:
    argv = job.argv()
    env = QProcessEnvironment()
    for key, value in os.environ.items():
        if key.upper() in _KEEP or key.startswith("LC_"):
            env.insert(key, value)
    # Never resolve an external tool through a relative or empty PATH entry.
    paths = [p for p in os.get_exec_path() if os.path.isabs(p)]
    env.insert("PATH", os.pathsep.join(paths) or os.defpath)
    env.insert("ANALIZATOR_GUI_BASE", os.getcwd())
    if os.environ.get(DATA_ENV):
        env.insert(DATA_ENV, str(data_dir().absolute()))
    for key, value in job.env.items():
        env.insert(key, value)
    # The installed interpreter's directory also exists in the mounted AppImage.
    proc.setWorkingDirectory(str(Path(argv[0]).absolute().parent))
    connect_log(proc, env)
    proc.setProcessEnvironment(env)
    proc.start(argv[0], argv[1:])
