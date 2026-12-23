# FILE: src/analizator/gui/runner.py
"""Runs one CLI job (gui/jobs.py) in a child process with live output, progress and Cancel (T-040b).

The dialog closes by itself when the job succeeds; on failure it stays open with the output.
"""
import contextlib
import io
import os
import re
import time

from PySide6.QtCore import QProcess, Qt, QTimer
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QLabel,
    QPlainTextEdit,
    QProgressBar,
    QVBoxLayout,
    QWidget,
)

from analizator.commands_fs import printable
from analizator.gui.diagnostic_log import consume
from analizator.gui.jobs import Job
from analizator.gui.process import start_job

# Tests with in-process fakes (commands_fs.USE_WORKER = False) run the job here instead of a child.
IN_PROCESS = False
CANCELLED = -2


def clean(line: str) -> str:
    return printable(line.rstrip("\r\n"))


class JobDialog(QDialog):
    def __init__(self, parent: QWidget | None, job: Job) -> None:
        super().__init__(parent)
        self.job = job
        self.code: int | None = None
        self.output: list[str] = []
        self._started = time.monotonic()
        self._buf = b""
        self.setWindowTitle(job.title)
        self.resize(640, 360)
        self.label = QLabel(job.title)
        self.label.setTextFormat(Qt.TextFormat.PlainText)
        self.bar = QProgressBar()
        self.bar.setRange(0, 0)  # busy: commands do not know their total amount of work
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Cancel)
        self.buttons.rejected.connect(self._cancel)
        lay = QVBoxLayout(self)
        for w in (self.label, self.bar, self.log, self.buttons):
            lay.addWidget(w)
        self.proc = QProcess(self)
        self.proc.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels)
        self.proc.readyReadStandardOutput.connect(self._read)
        self.proc.finished.connect(self._finished)
        self.proc.errorOccurred.connect(self._error)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._tick)

    def run(self) -> int:
        """Start the job, show the dialog until it is closed, return the exit code."""
        if IN_PROCESS:
            self._run_here()
        else:
            start_job(self.proc, self.job)
            self.timer.start(1000)
        if self.code is None or self.code != 0:
            self.exec()
        return CANCELLED if self.code is None else self.code

    def _run_here(self) -> None:
        from analizator.cli import main

        out = io.StringIO()
        saved = {k: os.environ.get(k) for k in self.job.env}
        os.environ.update(self.job.env)
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                code = main(list(self.job.args))
        finally:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
        for line in out.getvalue().splitlines():
            self._line(line)
        self._done(code)

    def _read(self) -> None:
        self._buf += bytes(self.proc.readAllStandardOutput().data())
        *lines, self._buf = self._buf.split(b"\n")
        for raw in lines:
            self._line(raw.decode("utf-8", errors="replace"))

    def _line(self, text: str) -> None:
        if consume(self.proc, text.rstrip("\r")):
            return
        line = clean(text)
        self.output.append(line)
        if self.job.args[:1] == ("unpack",) and line.startswith("unpack-result: "):
            return  # machine-readable result is consumed by the unpack flow, not displayed
        if line.startswith("progress: "):
            self.label.setText(f"{self.job.title}: {line.removeprefix('progress: ')}")
            if self.job.args[:1] == ("hash",) and (match := re.match(r"progress: (\d{1,3})[.](\d\d)%", line)):
                self.bar.setRange(0, 10000)
                self.bar.setValue(min(9999, int(match[1]) * 100 + int(match[2])))
        else:
            self.log.appendPlainText(line)

    def _tick(self) -> None:
        self.setWindowTitle(f"{self.job.title} ({int(time.monotonic() - self._started)} s)")

    def _finished(self, code: int, status: QProcess.ExitStatus) -> None:
        if self._buf:
            self._line(self._buf.decode("utf-8", errors="replace"))
            self._buf = b""
        crashed = status == QProcess.ExitStatus.CrashExit
        self._done(CANCELLED if crashed and self.code == CANCELLED else (1 if crashed else code))

    def _error(self, err: QProcess.ProcessError) -> None:
        if err == QProcess.ProcessError.FailedToStart:
            self._line(f"cannot start {self.job.argv()[0]}")
            self._done(1)

    def _done(self, code: int) -> None:
        self.timer.stop()
        self.code = code
        ok = code == 0
        if ok or self.bar.maximum() == 0:
            self.bar.setRange(0, 1)
            self.bar.setValue(int(ok))
        state = "done" if ok else ("cancelled" if code == CANCELLED else f"failed (exit {code})")
        self.label.setText(f"{self.job.title}: {state}")
        self.buttons.setStandardButtons(QDialogButtonBox.StandardButton.Close)
        if ok:
            self.accept()

    def _cancel(self) -> None:
        if self.code is not None:
            self.reject()
            return
        self.code = CANCELLED
        self.proc.kill()
        self.proc.waitForFinished(5000)
        self.reject()


def run_job(parent: QWidget | None, job: Job) -> tuple[int, list[str]]:
    dlg = JobDialog(parent, job)
    code = dlg.run()
    return code, dlg.output
