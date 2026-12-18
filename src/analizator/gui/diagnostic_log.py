"""Bounded session diagnostics. Ordinary Log text can contain sensitive evidence."""
import secrets
from collections import deque
from datetime import UTC, datetime
from pathlib import Path

from PySide6.QtCore import QObject, QProcess, QProcessEnvironment
from PySide6.QtWidgets import (
    QCheckBox,
    QHBoxLayout,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from analizator import diagnostics
from analizator.gui.dialogs import message, pick_save
from analizator.gui.i18n import tr


class DiagnosticLog(QWidget):
    def __init__(self, log: QPlainTextEdit) -> None:
        super().__init__()
        self.log = log
        self.lines: deque[str] = deque(maxlen=10000)
        self.verbose = QCheckBox(tr("Verbose diagnostics"))
        self.verbose.setChecked(diagnostics.verbose())
        self.automatic = QCheckBox(tr("Save in case if scan fails"))
        dump = QPushButton(tr("Save diagnostics..."))
        dump.clicked.connect(self.save)
        buttons = QHBoxLayout()
        buttons.addWidget(self.verbose)
        buttons.addWidget(self.automatic)
        buttons.addStretch()
        buttons.addWidget(dump)
        layout = QVBoxLayout(self)
        layout.addLayout(buttons)
        layout.addWidget(log)

    def receive(self, line: str) -> None:
        self.lines.append(line)
        diagnostics.write(line)
        if self.verbose.isChecked():
            self.log.appendPlainText("[verbose] " + line)

    def save(self) -> None:
        name = datetime.now(UTC).strftime("analizator-%Y%m%d-%H%M%SZ.log")
        path = pick_save(self, tr("Save diagnostics..."), "Log (*.log)", name)
        if path:
            try:
                self.dump(path)
            except (OSError, ValueError) as exc:
                message(self, str(exc))

    def failed_scan(self, case: Path | None, code: int) -> str:
        self.receive(f"{datetime.now(UTC).isoformat()} job_failure code={code}")
        if case is None or not self.automatic.isChecked():
            return ""
        path = case / datetime.now(UTC).strftime("analizator-failure-%Y%m%d-%H%M%S-%fZ.log")
        try:
            self.dump(str(path))
        except (OSError, ValueError) as exc:
            return tr("Cannot save diagnostics") + f" ({type(exc).__name__})"
        return tr("Diagnostics saved") + " — " + str(path)

    def dump(self, path: str) -> None:
        with diagnostics.new_log(path) as file:
            print(diagnostics.header(), file=file)
            for line in self.lines:
                print(line, file=file)


def find_log(parent: QObject | None) -> DiagnosticLog | None:
    while parent is not None:
        panel = getattr(parent, "diagnostic_log", None)
        if isinstance(panel, DiagnosticLog):
            return panel
        parent = parent.parent()
    return None


def connect_log(proc: QProcess, env: QProcessEnvironment) -> None:
    panel = find_log(proc.parent())
    if panel is not None:
        # A job-specific prefix separates diagnostics from untrusted CLI output.
        prefix = "diag-" + secrets.token_hex(16) + ":"
        env.insert(diagnostics.CHANNEL, prefix)
        proc.setProperty("diagPrefix", prefix)
        proc.setProperty("diagPanel", panel)


def consume(proc: QProcess, line: str) -> bool:
    prefix = proc.property("diagPrefix")
    if prefix and line.startswith(prefix):
        proc.property("diagPanel").receive(line[len(prefix):512])
        return True
    return False
