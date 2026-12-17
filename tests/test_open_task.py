"""Qt keeps processing events while the background opener owns the session."""
import threading

import pytest

from analizator.worker.open_progress import OpenProgress, current_progress


def test_stages_allowlist():
    progress = OpenProgress()
    for name in (None, {}, "external label", "unlock", "metadata"):
        progress.stage(name)
    assert [name for name, _ in progress.stages()] == ["unlock", "metadata"]
    for _ in range(100):
        progress.stage("root")
    assert len(progress.stages()) == 16


@pytest.fixture
def parent():
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication, QWidget

    app = QApplication.instance() or QApplication([])
    parent = QWidget()
    yield parent
    parent.close()
    app.processEvents()


def test_timer_and_metrics(parent):
    from PySide6.QtCore import QTimer

    from analizator.gui.open_task import run_open

    log = []
    tick = threading.Event()
    owner = threading.get_ident()

    def operation():
        assert threading.get_ident() != owner
        progress = current_progress()
        progress.stage("metadata")
        progress.record(2 << 20)
        assert tick.wait(3)
        return "private result"

    QTimer.singleShot(20, tick.set)
    assert run_open(parent, "test", operation, log.append) == "private result"
    assert "private" not in log[0] and "2.00 MiB" in log[0]
    assert current_progress() is None


def test_cancel_waits_and_discards_late_session(parent):
    import time

    from PySide6.QtCore import QTimer

    from analizator.gui.open_task import OpenCancelled, _Opening, run_open

    discarded = []

    def operation():
        progress = current_progress()
        end = time.monotonic() + 3
        while not progress.cancelled() and time.monotonic() < end:
            time.sleep(0.005)
        return "late"

    QTimer.singleShot(30, lambda: parent.findChild(_Opening).reject())
    with pytest.raises(OpenCancelled):
        run_open(parent, "test", operation, lambda _: None, discarded.append)
    assert discarded == ["late"]


def test_error_not_written_to_timing_log(parent):
    from analizator.gui.open_task import run_open

    def operation():
        raise ValueError("private message")

    log = []
    with pytest.raises(ValueError, match="private message"):
        run_open(parent, "test", operation, log.append)
    assert "private" not in log[0]


def test_opening_labels_are_plain(parent):
    from PySide6.QtCore import Qt

    from analizator.gui.open_task import _Opening

    dialog = _Opening(parent, "<b>image</b>", OpenProgress())
    assert dialog.stage.text() == "<b>image</b>"
    assert dialog.stage.textFormat() == dialog.stats.textFormat() == Qt.TextFormat.PlainText
    dialog.deleteLater()
