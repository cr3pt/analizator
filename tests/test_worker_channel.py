"""Channel error cap: errors past MAX_ERRORS are counted, not lost (TP-3)."""
import io

from analizator.ipc.frames import read_frame
from analizator.ipc.messages import WORKER_TO_PARENT, Done, ErrorMsg, decode
from analizator.worker.client import MAX_ERRORS, Channel


def _channel() -> tuple[Channel, io.BytesIO]:
    out = io.BytesIO()
    return Channel(io.BytesIO(), out), out


def _frames(out: io.BytesIO) -> list[dict]:
    out.seek(0)
    frames: list[dict] = []
    while True:
        obj = read_frame(out)
        if obj is None:
            return frames
        frames.append(obj)


def _messages(out: io.BytesIO) -> list[object]:
    return [decode(f, WORKER_TO_PARENT) for f in _frames(out)]


def test_all_errors_reach_the_parent_up_to_the_cap():
    ch, out = _channel()
    for _ in range(MAX_ERRORS):
        ch.error("boom")
    ch.done()
    msgs = _messages(out)
    assert ch.errors_sent == MAX_ERRORS and ch.errors_suppressed == 0
    assert sum(isinstance(m, ErrorMsg) for m in msgs) == MAX_ERRORS
    assert msgs[-1] == Done(0)


def test_overflow_is_counted_and_announced_once():
    ch, out = _channel()
    for _ in range(MAX_ERRORS + 7):
        ch.error("boom")
    ch.done()
    msgs = _messages(out)
    assert ch.errors_sent == MAX_ERRORS and ch.errors_suppressed == 7
    errors = [m for m in msgs if isinstance(m, ErrorMsg)]
    assert len(errors) == MAX_ERRORS + 1
    assert errors[-1].id is None
    assert errors[-1].message == "7 further errors suppressed by MAX_ERRORS"
    assert msgs[-1] == Done(0)
    assert sum(isinstance(m, Done) for m in msgs) == 1


def test_no_overflow_means_no_announcement():
    ch, out = _channel()
    ch.error("boom")
    ch.done()
    msgs = _messages(out)
    assert [m.message for m in msgs if isinstance(m, ErrorMsg)] == ["boom"]


def test_announcement_counts_the_whole_overflow():
    ch, out = _channel()
    for _ in range(MAX_ERRORS * 2):
        ch.error("boom")
    ch.done()
    msgs = _messages(out)
    errors = [m for m in msgs if isinstance(m, ErrorMsg)]
    assert errors[-1].message == f"{MAX_ERRORS} further errors suppressed by MAX_ERRORS"
    assert len(errors) == MAX_ERRORS + 1
