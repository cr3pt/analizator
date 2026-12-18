"""Run one evidence operation off the UI thread, keeping its session exclusive."""
import time
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import UTC, datetime

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import QDialog, QLabel, QProgressBar, QPushButton, QVBoxLayout, QWidget

from analizator.gui.diagnostic_log import find_log
from analizator.gui.i18n import tr
from analizator.worker.open_progress import OpenProgress


class OpenCancelled(RuntimeError):
    pass


def _metrics(progress: OpenProgress, elapsed: float) -> str:
    requests, count = progress.snapshot()
    mib = count / (1 << 20)
    return (f"{elapsed:.1f} s   ·   {tr('Reads')}: {requests}   ·   "
            f"IPC: {mib:.2f} MiB   ·   {mib / max(elapsed, 0.001):.2f} MiB/s")


class _Opening(QDialog):
    def __init__(self, parent: QWidget, title: str, progress: OpenProgress) -> None:
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setMinimumWidth(440)
        self.progress = progress
        self.stage = QLabel()
        self.stage.setTextFormat(Qt.TextFormat.PlainText)
        self.stage.setText(title)
        self.stats = QLabel()
        self.stats.setTextFormat(Qt.TextFormat.PlainText)
        bar = QProgressBar()
        bar.setRange(0, 0)
        self.stop = QPushButton(tr("Cancel"))
        self.stop.clicked.connect(self.reject)
        layout = QVBoxLayout(self)
        for widget in (self.stage, bar, self.stats, self.stop):
            layout.addWidget(widget)
        self.timer = QTimer(self)

    def reject(self) -> None:
        # Esc and the window close button also wait for worker cleanup.
        self.progress.cancel()
        self.stop.setEnabled(False)
        self.stage.setText(tr("Cancelling…"))

    def wait(self, future: Future, start: float) -> None:
        def update() -> None:
            if future.done():
                self.accept()
                return
            self.stats.setText(_metrics(self.progress, time.monotonic() - start))
            stages = self.progress.stages()
            if stages and not self.progress.cancelled():
                self.stage.setText(tr("OPEN_" + stages[-1][0]))

        self.timer.timeout.connect(update)
        self.timer.start(50)
        self.setWindowModality(Qt.WindowModality.ApplicationModal)
        self.exec()
        self.timer.stop()
        self.timer.timeout.disconnect(update)


def run_open[T](parent: QWidget, title: str, task: Callable[[], T], log: Callable[[str], None],
                discard: Callable[[T], None] | None = None) -> T:
    """Only plain Python values cross the thread boundary. Never log task arguments."""
    progress = OpenProgress()
    start = time.monotonic()

    def work() -> T:
        with progress.track():
            return task()

    with ThreadPoolExecutor(max_workers=1, thread_name_prefix="open-image") as pool:
        future = pool.submit(work)
        if not future.done():
            dialog = _Opening(parent, title, progress)
            try:
                dialog.wait(future, start)
            finally:
                dialog.deleteLater()
    end = time.monotonic()
    stages = progress.stages()
    times = []
    for i, (name, since) in enumerate(stages):
        until = stages[i + 1][1] if i + 1 < len(stages) else end
        times.append(f"{tr('OPEN_' + name)} {until - since:.2f} s")
    status = "cancelled" if progress.cancelled() else "failed" if future.exception() else "done"
    panel = find_log(parent)
    if panel is not None:
        reads, count = progress.snapshot()
        names = ",".join(name for name, _ in stages) or "-"
        panel.receive(f"{datetime.now(UTC).isoformat()} open status={status} seconds={end - start:.3f} "
                      f"reads={reads} bytes_served={count} stages={names}")
    log(" · ".join([title, tr(status), _metrics(progress, end - start), *times]))
    if progress.cancelled():
        if discard and future.exception() is None:
            discard(future.result())
        raise OpenCancelled(tr("cancelled"))
    return future.result()
