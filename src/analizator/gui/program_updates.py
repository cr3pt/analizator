"""Offer a retrieved Git revision without changing the open application or evidence."""
import json
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from PySide6.QtCore import QObject, Qt, QTimer
from PySide6.QtWidgets import QMessageBox, QPushButton

from analizator import program_update
from analizator.gui.actions import settings
from analizator.gui.background import BackgroundJob
from analizator.gui.dialogs import message
from analizator.gui.i18n import tr
from analizator.gui.jobs import Job
from analizator.rules.store import data_dir

if TYPE_CHECKING:
    from analizator.gui.app import MainWindow

_CHECK_INTERVAL = 6 * 3600
_HANDOFFS: list[subprocess.Popen] = []


@dataclass(frozen=True)
class Candidate:
    checkout: Path
    current: str
    target: str


@dataclass(frozen=True)
class CheckProgram(Job):
    def argv(self) -> list[str]:
        return [sys.executable, "-I", "-m", "analizator.program_update", "check"]


def _result(output: list[str]) -> Candidate | None:
    if len(output) != 1 or len(output[0]) > 4096:
        raise ValueError("invalid program update response")
    data = json.loads(output[0])
    if type(data) is not dict or set(data) != {"checkout", "current", "target"}:
        raise ValueError("invalid program update response")
    if any(type(data[key]) is not str for key in data):
        raise ValueError("invalid program update response")
    path = Path(data["checkout"])
    if not path.is_absolute():
        raise ValueError("invalid checkout path")
    current, target = data["current"], data["target"]
    if current == target == "":
        return None
    if not program_update.SHA.fullmatch(current) or not program_update.SHA.fullmatch(target):
        raise ValueError("invalid program update revision")
    return Candidate(path, current, target)


class ProgramUpdates(QObject):
    def __init__(self, win: MainWindow, idle: Callable[[], bool]) -> None:
        super().__init__(win)
        self.win, self.idle = win, idle
        self.ready: Candidate | None = None
        self.queued: Candidate | None = None
        self._job: BackgroundJob | None = None
        self._next = 0.0
        self._restart = False
        self._closing = False
        self.button = QPushButton(tr("Program update ready"), win)
        self.button.clicked.connect(self.offer)
        win.statusBar().addPermanentWidget(self.button)
        self.button.hide()
        self.timer = QTimer(self)
        self.timer.setInterval(60_000)
        self.timer.timeout.connect(self._tick)
        if self.enabled:
            self.timer.start()
            QTimer.singleShot(10_000, self, self._tick)

    @property
    def enabled(self) -> bool:
        return settings().value("updates/program_enabled", False, type=bool)

    def set_enabled(self, enabled: bool) -> None:
        settings().setValue("updates/program_enabled", enabled)
        if enabled:
            self.timer.start()
            self._tick()
        else:
            self.timer.stop()

    def show_log(self) -> None:
        path = data_dir() / "updates" / "last-update.log"
        try:
            with path.open("rb") as stream:
                stream.seek(max(0, stream.seek(0, 2) - 8192))
                text = stream.read(8192).decode("utf-8", errors="replace")
        except FileNotFoundError:
            text = tr("No program update results recorded yet.")
        except OSError as exc:
            text = str(exc)
        message(self.win, text, warning=False)

    def _tick(self) -> None:
        if self.enabled and not self.ready and not self.queued and time.monotonic() >= self._next and self.idle():
            self.check(manual=False)

    def check(self, manual: bool = True) -> None:
        if self.queued is not None:
            if manual:
                self.offer()
            return
        if self._job is not None:
            return
        if not self.idle():
            if manual:
                message(self.win, tr("Wait for active work before updating."))
            return
        self._next = time.monotonic() + _CHECK_INTERVAL
        job = self._job = BackgroundJob(self, CheckProgram("Check Analizator program update", ()))
        job.finished.connect(lambda code: self._checked(job, code, manual))
        job.start()

    def _checked(self, job: BackgroundJob, code: int, manual: bool) -> None:
        try:
            self._job = None
            if self._closing:
                return
            if code != 0:
                raise ValueError("\n".join(job.output[-5:]) or tr("Program update check failed."))
            self.ready = _result(job.output)
            self.button.setVisible(self.ready is not None)
            if manual:
                if self.ready is None:
                    message(self.win, tr("No program update available."), warning=False)
                else:
                    self.offer()
        except (OSError, ValueError) as exc:
            self.win._log(str(exc))
            if manual:
                message(self.win, str(exc))
        finally:
            job.deleteLater()

    def offer(self) -> None:
        candidate = self.ready
        if candidate is None:
            return
        if self.queued is not None:
            if QMessageBox.question(self.win, tr("Program update queued"),
                                    tr("Cancel the scheduled program update?"),
                                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                                    QMessageBox.StandardButton.No) == QMessageBox.StandardButton.Yes:
                self.queued = None
                self.button.setText(tr("Program update ready"))
            return
        if not self.idle():
            message(self.win, tr("Wait for active work before updating."))
            return
        box = QMessageBox(QMessageBox.Icon.Information, tr("Program update ready"), "",
                          QMessageBox.StandardButton.Cancel, self.win)
        box.setTextFormat(Qt.TextFormat.PlainText)
        box.setText(tr("Install GitHub revision {} from the clean local checkout?").format(candidate.target[:12])
                    + f"\n{candidate.checkout}\n\n"
                    + tr("Other Analizator windows should be closed. Rules are not downloaded here."))
        now = box.addButton(tr("Install and restart"), QMessageBox.ButtonRole.AcceptRole)
        later = box.addButton(tr("Install on next quit"), QMessageBox.ButtonRole.ActionRole)
        box.setDefaultButton(QMessageBox.StandardButton.Cancel)
        box.exec()
        picked = box.clickedButton()
        if picked not in (now, later):
            return
        self.queued, self._restart = candidate, picked is now
        if self._restart:
            if not self.win.close():
                self.queued, self._restart = None, False
        else:
            self.button.setText(tr("Program update queued"))

    def before_close(self) -> bool:
        """Stage a separate helper only when the GUI and its case jobs are idle."""
        if self.queued is None:
            self._closing = True
            if self._job is not None and self._job.running:
                self._job.cancel()
            return True
        if not self.idle():
            message(self.win, tr("Finish active work before closing with a queued update."))
            return False
        candidate = self.queued
        try:
            installed = program_update.Installation.discover()
            if installed.checkout != candidate.checkout:
                raise ValueError("the installed source changed after approval")
            args = [str(installed.base_python), "-I", str(Path(program_update.__file__).absolute()), "apply",
                    str(installed.prefix), str(candidate.checkout), candidate.current, candidate.target,
                    "--log-dir", str(data_dir().absolute() / "updates")]
            if self._restart:
                args.append("--restart")
                if self.win.case:
                    args += ["--case", str(self.win.case.dir.absolute())]
                if self.win.tz:
                    args += ["--tz", self.win.tz]
            detached = ({"creationflags": subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP}
                        if sys.platform == "win32" else {"start_new_session": True})
            # Keep the pipe open until this process terminates, not merely until its window hides.
            proc = subprocess.Popen(args, cwd=installed.base_python.parent, stdin=subprocess.PIPE,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **detached)
            _HANDOFFS.append(proc)
        except (OSError, ValueError) as exc:
            self.queued, self._restart = None, False
            self.button.setText(tr("Program update ready"))
            message(self.win, str(exc))
            return False
        self.queued = None
        self._closing = True
        return True
