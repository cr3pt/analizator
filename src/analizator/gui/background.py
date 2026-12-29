# FILE: src/analizator/gui/background.py
"""A CLI job (gui/jobs.py) running in the background, without a modal window (scan, T-050).

The main window stays usable: Files, previews, Artifacts and Timeline can be browsed while the
child process works. Progress and a Cancel button sit in the status bar (ScanStatus); the output
goes to the Log tab when the job ends.
"""
import re
import secrets
import time
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

from PySide6.QtCore import QObject, QProcess, QTimer, Signal
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QHBoxLayout,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from analizator import scan_activity, scan_live
from analizator.gui import runner
from analizator.gui.case_panel import label
from analizator.gui.diagnostic_log import consume
from analizator.gui.i18n import tr
from analizator.gui.jobs import Job
from analizator.gui.process import start_job
from analizator.gui.scan_awake import ScanAwake
from analizator.gui.scan_health import STALL_AFTER, ScanHealth
from analizator.scan_checklist import CHANNEL, decode


class BackgroundJob(QObject):
    progress = Signal(str)
    checklist = Signal(object)
    live_hit = Signal(object)
    current_file = Signal(object)
    finished = Signal(int)
    awake_warning = Signal(str)

    def __init__(self, parent: QObject | None, job: Job) -> None:
        super().__init__(parent)
        self.job = job
        self.code: int | None = None
        self.output: list[str] = []
        self.started = time.monotonic()
        self.health = ScanHealth()
        self._keep_awake = False
        self._awake = ScanAwake()
        self.progress.connect(self._health_progress)
        self.checklist.connect(self.health.observe)
        self.live_hit.connect(self._health_hit)
        self._buf = b""
        self._cancelled = False
        self.keep_previews = True
        self.preview_save_error = ""
        self._checklist_prefix = ""
        self._live_prefix = ""
        self._activity_prefix = ""
        self._activity_dir = None
        self._activity_gate = None
        self._activity_generation = 0
        self.proc = QProcess(self)
        self.proc.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels)
        self._health_timer = QTimer(self)
        self._health_timer.setInterval(5000)
        self._health_timer.timeout.connect(self._health_sample)
        self.proc.started.connect(self._started)
        self.proc.readyReadStandardOutput.connect(self._read)
        self.proc.finished.connect(self._finished)
        self.proc.errorOccurred.connect(self._error)

    def _started(self) -> None:
        if is_scan(self.job):
            self.keep_awake(self._keep_awake)
            self._health_sample()
            self._health_timer.start()

    def keep_awake(self, enabled: bool) -> None:
        self._keep_awake = enabled
        if not enabled:
            try:
                self._awake.stop()
            except OSError:
                self.awake_warning.emit(tr("Could not release the sleep lock. Quit Analizator to release it."))
        elif is_scan(self.job) and self.running and self.proc.state() == QProcess.ProcessState.Running:
            try:
                self._awake.start()
            except (OSError, AttributeError):
                self.awake_warning.emit(tr("Could not prevent sleep. The scan is still running."))

    def _health_sample(self) -> None:
        self.health.sample(int(self.proc.processId()))

    def _health_progress(self, text: str) -> None:
        # Speed and ETA change without additional work; they cannot reset the warning.
        self.health.observe_text(split_eta(text.partition(" | ")[0])[0].strip())

    def _health_hit(self, _hit: dict) -> None:
        self.health.last_work = self.health.clock()

    @property
    def running(self) -> bool:
        return self.code is None

    def start(self) -> None:
        if runner.IN_PROCESS:  # tests: the in-process run blocks, so the job ends before start returns
            dlg = runner.JobDialog(None, self.job)
            dlg._run_here()
            self.output = dlg.output
            self._done(dlg.code if dlg.code is not None else 1)
            return
        launch = self.job
        if launch.args[:1] == ("scan",):
            self._checklist_prefix = "steps-" + secrets.token_hex(16) + ":"
            self._live_prefix = "hits-" + secrets.token_hex(16) + ":"
            launch = replace(launch, env={**launch.env, CHANNEL: self._checklist_prefix,
                                          scan_live.CHANNEL: self._live_prefix, **self._activity_env()})
        start_job(self.proc, launch)

    def _activity_env(self) -> dict[str, str]:
        try:
            self._activity_dir = TemporaryDirectory(prefix="analizator-scan-view-")
            path = str(Path(self._activity_dir.name) / "control")
            self._activity_gate = scan_activity.make_gate(path)
        except (OSError, ValueError):
            return {}
        self._activity_prefix = "files-" + secrets.token_hex(16) + ":"
        self._activity_gate[0] = self._activity_generation
        return {scan_activity.CHANNEL: self._activity_prefix, scan_activity.GATE_ENV: path}

    def show_current_files(self, enabled: bool) -> None:
        self._activity_generation = self._activity_generation % 255 + 1 if enabled else self._activity_generation
        if self._activity_gate is not None:
            self._activity_gate[0] = self._activity_generation if enabled else 0

    def cancel(self) -> None:
        if self.code is None:
            self._cancelled = True
            self.proc.kill()
            self.proc.waitForFinished(5000)

    def _read(self) -> None:
        self._buf += bytes(self.proc.readAllStandardOutput().data())
        *lines, self._buf = self._buf.split(b"\n")
        for raw in lines:
            self._line(raw.decode("utf-8", errors="replace"))

    def _line(self, text: str) -> None:
        if self._activity_prefix and text.startswith(self._activity_prefix):
            if self._activity_gate is not None and (generation := self._activity_gate[0]):
                item = scan_activity.decode(text[len(self._activity_prefix):])
                if item is not None and item["event"]["generation"] == generation:
                    self.current_file.emit(item)
            return
        if self._checklist_prefix and text.startswith(self._checklist_prefix):
            event = decode(text[len(self._checklist_prefix):])
            if event is not None:
                self.checklist.emit(event)
            return
        if self._live_prefix and text.startswith(self._live_prefix):
            hit = scan_live.decode(text[len(self._live_prefix):].rstrip("\r"))
            if hit is not None:
                self.live_hit.emit(hit)
            return
        if consume(self.proc, text.rstrip("\r")):
            return
        line = runner.clean(text)
        if line.startswith("progress: "):
            self.progress.emit(line.removeprefix("progress: "))
        else:
            self.output.append(line)

    def _finished(self, code: int, status: QProcess.ExitStatus) -> None:
        self._read()
        if self._buf:
            self._line(self._buf.decode("utf-8", errors="replace"))
            self._buf = b""
        if self._cancelled:
            self._done(runner.CANCELLED)
        else:
            self._done(1 if status == QProcess.ExitStatus.CrashExit else code)

    def _error(self, err: QProcess.ProcessError) -> None:
        if err == QProcess.ProcessError.FailedToStart and self.code is None:
            self.output.append(f"cannot start {self.job.argv()[0]}")
            self._done(1)

    def _done(self, code: int) -> None:
        if self.code is None:
            self.code = code
            self._health_timer.stop()
            self.keep_awake(False)
            if self._activity_gate is not None:
                self._activity_gate[0] = 0
                self._activity_gate.close()
                self._activity_gate = None
            if self._activity_dir is not None:
                try:
                    self._activity_dir.cleanup()
                except OSError:
                    pass  # a terminating Windows worker can still release its read handle
                self._activity_dir = None
            self.finished.emit(code)


_ETA = re.compile(r"(?P<pct>\d{1,2})% ETA (?P<left>[~<][^)]{1,24})")


def split_eta(text: str) -> tuple[str, int | None, str | None]:
    """CLI progress text -> (text without 'NN% ETA ~t', percent, time left); see scan_eta.py."""
    m = _ETA.search(text)
    if m is None:
        return text, None, None
    rest = (text[:m.start()].rstrip() + text[m.end():]).replace(" )", ")")
    return rest, int(m["pct"]), m["left"]


def describe_progress(text: str, preliminary: bool = False) -> tuple[str, int | None, str | None, str]:
    """The same human-readable progress and metrics in the status bar and scan window."""
    main, _, metrics = text.partition(" | ")
    if preliminary:
        labels = {"hashes": "preliminary: hash database and file types in one pass", "unrecognized": "Unrecognized files",
                  "recognized": "Recognized files in background"}

        def readable(match: re.Match[str]) -> str:
            engine, phase, count = match.groups()
            if phase is None and engine != "hashes":
                return match[0]
            step = tr(labels[phase or engine])
            return f"({step}{' · ' + engine if phase else ''} · {count})"

        workers = re.fullmatch(r"preliminary: (hashes|classification) completed with (\d+) workers", main)
        if workers:
            main = tr("Classification complete ({n} workers)" if workers[1] == "classification"
                      else "Hashes complete ({n} workers)").format(n=workers[2])
        elif main.startswith("preliminary: "):
            main = tr(main)
        else:
            main = re.sub(r"\((hashes|signatures|macho|binids|clamav|yara)(?:_(unrecognized|recognized))?"
                          r" · (\d+) entries\)", readable, main)
    main = re.sub(r"counting files: (\d+)", lambda m: tr("Counting entries: {n}").format(n=m[1]), main)
    main = re.sub(r"^(YARA|CLAMAV|SIGNATURES): scanning with (\d+) workers$",
                  lambda m: tr("{engine}: scanning with {n} workers").format(
                      engine=tr("File signatures") if m[1] == "SIGNATURES" else m[1], n=m[2]), main)
    main = re.sub(r"^SIGNATURES: priority scan with (\d+) workers$",
                  lambda m: tr("File signatures: priority ({n} worker slots)").format(n=m[1]), main)
    main = re.sub(r"^scanning independent detectors with (\d+) workers$",
                  lambda m: tr("Independent detectors: {n} workers").format(n=m[1]), main)
    mixed = re.fullmatch(r"scanning (structural detectors and )?(ClamAV(?: and YARA)?|YARA) together", main)
    if mixed:
        engines = mixed[2].replace(" and ", " + ")
        main = tr("Parallel structural detectors and {engines}" if mixed[1] else "Parallel: {engines}").format(
            engines=engines)
    readable, pct, left = split_eta(main)
    return readable, pct, left, metrics


def elapsed(secs: int) -> str:
    return f"{secs // 3600}:{secs % 3600 // 60:02d}:{secs % 60:02d}" if secs >= 3600 else f"{secs // 60}:{secs % 60:02d}"


def is_scan(job: Job) -> bool:
    return job.args[:1] == ("scan",) or job.args[:2] == ("memory", "scan")


class ScanStatus(QWidget):
    """Status bar part: what runs, its last progress line, elapsed time, time left and Cancel."""

    cancel_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.job: BackgroundJob | None = None
        self.text = label("", wrap=False)
        self.bar = QProgressBar()
        self.bar.setRange(0, 0)
        self.bar.setMaximumWidth(120)
        self.bar.setTextVisible(False)
        self.cancel = QPushButton(tr("Cancel"))
        self.progress_btn = QPushButton(tr("Progress"))
        self.show_btn = QPushButton(tr("Show artifacts"))
        self.errors_btn = QPushButton(tr("Show errors"))
        self.errors_btn.clicked.connect(self._show_errors)
        self._details = ""
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        for w in (self.text, self.bar, self.progress_btn, self.cancel, self.show_btn, self.errors_btn):
            lay.addWidget(w)
        self.cancel.clicked.connect(self.cancel_requested.emit)
        self._progress = ""
        self._left: str | None = None
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._render)
        self.hide()

    def watch(self, job: BackgroundJob) -> None:
        self.job, self._progress, self._left = job, "", None
        self.text.setToolTip("")
        job.progress.connect(self._on_progress)
        self.bar.setRange(0, 0)
        self.bar.show()
        self.cancel.show()
        self.progress_btn.setVisible(is_scan(job.job))
        self.show_btn.hide()
        self.clear_details()
        self.show()
        self._render()
        self.timer.start(1000)

    def ended(self, text: str, can_show: bool, details: str = "") -> None:
        self.timer.stop()
        self.bar.hide()
        self.cancel.hide()
        self.show_btn.setVisible(can_show)
        self.text.setText(text)
        self._details = details
        self.errors_btn.setVisible(bool(details))

    def clear_details(self) -> None:
        self._details = ""
        self.errors_btn.hide()

    def _show_errors(self) -> None:
        if not self._details:
            return
        dialog = QDialog(self)
        dialog.setWindowTitle(tr("Scan details"))
        dialog.resize(780, 400)
        summary = label(self.text.text())
        body = QPlainTextEdit()
        body.setReadOnly(True)
        body.setPlainText(self._details)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(dialog.reject)
        layout = QVBoxLayout(dialog)
        for widget in (summary, body, buttons):
            layout.addWidget(widget)
        dialog.exec()
        dialog.deleteLater()

    def _on_progress(self, text: str) -> None:
        preliminary = (self.job is not None and "--hashdb" in self.job.job.args
                       and "--hashdb-last" not in self.job.job.args)
        self._progress, pct, self._left, metrics = describe_progress(text, preliminary)
        self.text.setToolTip(metrics)
        if pct is None:
            self.bar.setRange(0, 0)
        else:
            self.bar.setRange(0, 100)
            self.bar.setValue(pct)
        self._render()

    def _render(self) -> None:
        if self.job is None or not self.job.running:
            return
        secs = int(time.monotonic() - self.job.started)
        tail = f": {self._progress}" if self._progress else ""
        left = f" \u00b7 {tr('left')} {self._left}" if self._left else ""
        if is_scan(self.job.job) and self.job.health.age >= STALL_AFTER:
            tail = f": {tr('No scan progress for {time}').format(time=elapsed(self.job.health.age))}"
            left = ""
        self.text.setText(f"{self.job.job.title} ({elapsed(secs)}){tail}{left}")


def on_finish(job: BackgroundJob, then: Callable[[int], None]) -> None:
    """Calls then(code) when job ends, also when it already ended (in-process tests)."""
    if job.code is not None:
        then(job.code)
    else:
        job.finished.connect(then)
