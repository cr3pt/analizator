"""Opt-in automatic refresh of already installed rule sources. Never restarts the GUI."""
import time
from collections.abc import Callable

from PySide6.QtCore import QObject, QSettings, QTimer, Signal

from analizator.commands_rules import EXIT_BUSY
from analizator.gui.background import BackgroundJob, on_finish
from analizator.gui.i18n import tr
from analizator.gui.jobs import Job

ENABLED = "updates/rules_enabled"
LAST_SUCCESS = "updates/rules_last_success"
INTERVAL = 24 * 60 * 60
RETRY = 60 * 60
POLL_MS = 60_000


class AutoRules(QObject):
    running_changed = Signal(bool)

    def __init__(self, parent: QObject, idle: Callable[[], bool], log: Callable[[str], None],
                 refreshed: Callable[[], None] | None = None) -> None:
        super().__init__(parent)
        self._settings = QSettings("analizator", "analizator")
        self._idle, self._log, self._refreshed = idle, log, refreshed
        self._job: BackgroundJob | None = None
        self._retry_after = 0.0
        self._timer = QTimer(self)
        self._timer.setInterval(POLL_MS)
        self._timer.timeout.connect(self._tick)
        if self.enabled:
            self._timer.start()

    @property
    def enabled(self) -> bool:
        return bool(self._settings.value(ENABLED, False, type=bool))

    @property
    def running(self) -> bool:
        return self._job is not None

    def set_enabled(self, enabled: bool) -> None:
        self._settings.setValue(ENABLED, enabled)
        if enabled:
            self._timer.start()
            QTimer.singleShot(0, self._tick)
        else:
            self.stop()

    def stop(self) -> None:
        """Stop scheduling; the owner is responsible for allowing any commit to finish."""
        self._timer.stop()

    def _tick(self) -> None:
        if not self._timer.isActive() or not self.enabled or time.monotonic() < self._retry_after:
            return
        now = int(time.time())
        try:
            last = int(self._settings.value(LAST_SUCCESS, 0))
        except (TypeError, ValueError):
            last = 0
        if not 0 <= now - last < INTERVAL:
            self.check_now()

    def check_now(self) -> bool:
        if self.running or not self._idle():
            return False
        definition = Job(tr("Update rules and databases"), ("rules", "update", "--installed-only"))
        job = self._job = BackgroundJob(self, definition)
        self.running_changed.emit(True)
        job.start()
        on_finish(job, self._finished)
        return True

    def _finished(self, code: int) -> None:
        job = self._job
        if job is None:
            return
        self._job = None
        self.running_changed.emit(False)
        if code == EXIT_BUSY:
            self._retry_after = time.monotonic() + POLL_MS / 1000
        elif code == 0:
            self._settings.setValue(LAST_SUCCESS, int(time.time()))
            self._retry_after = 0
        else:
            self._retry_after = time.monotonic() + RETRY
        if code != EXIT_BUSY:
            self._log(f"[{job.job.title}]")
            for line in job.output:
                self._log(line)
            self._log(f"exit {code}")
            if self._refreshed is not None:
                self._refreshed()
        job.deleteLater()
