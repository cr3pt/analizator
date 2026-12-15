# FILE: tests/test_scan_eta.py
"""Time left of a scan: worker progress reports (fs_progress), estimate (scan_eta), CLI and GUI text."""
import io

import pytest

from analizator.contracts.types import FileEntry
from analizator.progress_line import ProgressLine
from analizator.scan_eta import LinearEta, ScanEta, check, fmt_left
from analizator.worker.tasks.fs_progress import Tracker
from analizator.worker.tasks.fs_scan import scan_steps


class Clock:
    def __init__(self) -> None:
        self.t = 0.0

    def __call__(self) -> float:
        return self.t


class FakeFs:
    def __init__(self, n: int) -> None:
        self.entries = [FileEntry(f"/f{i}", i, "file", 1000) for i in range(n)] + [FileEntry("/d", 99, "dir", 0)]

    def walk(self):
        return iter(self.entries)


def test_fmt_left():
    assert fmt_left(3) == "<10 s"
    assert fmt_left(47) == "~40 s"
    assert fmt_left(125) == "~2 min 00 s"
    assert fmt_left(14 * 60 + 20) == "~14 min"
    assert fmt_left(2 * 3600 + 5 * 60) == "~2 h 05 min"


def test_scan_steps_follow_scan_order():
    assert scan_steps(["yara", "quarantine", "cron", "signatures"]) == \
        ["signatures", "quarantine", "quarantine", "cron", "yara"]


def test_tracker_counts_then_reports_steps():
    got: list[dict] = []
    clock = Clock()
    t = Tracker(got.append, clock)
    fs = FakeFs(3)
    t.plan(fs, ["signatures", "yara"])
    assert got[-1] == {"phase": "plan", "steps": ["signatures", "yara"], "files": 4, "bytes": 3000, "seconds": 0.0}
    for _ in t.walk(fs.walk()):
        clock.t += 1
    assert got[-1]["step"] == 0 and got[-1]["files"] >= 3
    t.walk(fs.walk())  # a detector that never iterates still starts its step
    assert got[-1] == {"phase": "step", "step": 1, "files": 0, "bytes": 0}
    list(t.walk(fs.walk()))
    assert got[-1] == {"phase": "step", "step": 2, "files": 4, "bytes": 3000}  # end of walk


def test_check_drops_malformed_reports():
    assert check({"phase": "plan", "steps": ["Bad name"], "files": 1, "bytes": 1, "seconds": 1}) is None
    assert check({"phase": "step", "step": -1, "files": 0, "bytes": 0}) is None
    assert check({"phase": "count", "files": True}) is None
    assert check(["x"]) is None


def test_eta_walk_steps_then_content_step():
    clock = Clock()
    eta = ScanEta(["hashes"], clock)
    assert eta.status() is None
    eta.feed({"phase": "count", "files": 10})
    assert eta.status() == "counting files: 10"
    clock.t = 10.0
    eta.feed({"phase": "plan", "steps": ["launchd", "tcc"], "files": 1000, "bytes": 3_000_000_000, "seconds": 10})
    eta.feed({"phase": "step", "step": 0, "files": 0, "bytes": 0})
    clock.t = 20.0
    eta.feed({"phase": "step", "step": 0, "files": 500, "bytes": 0})
    # walk 50 files/s: 10 s + 20 s left, then hashes 20 s walk + 10 s for 3 GB at the default rate
    assert eta.remaining() == 60.0
    assert eta.status() == "launchd 1/3 25% ETA ~1 min 00 s"
    clock.t = 30.0
    eta.feed({"phase": "step", "step": 0, "files": 1000, "bytes": 0})
    eta.feed({"phase": "step", "step": 1, "files": 0, "bytes": 0})
    assert eta.walk_files == 1000 and eta.walk_time == 20.0
    clock.t = 40.0
    eta.feed({"phase": "step", "step": 0, "files": 0, "bytes": 0}, base=2)  # digests run: its step 0 = hashes
    clock.t = 50.0
    eta.feed({"phase": "step", "step": 0, "files": 400, "bytes": 1_000_000_000}, base=2)
    assert eta.remaining() == 20.0  # hashes measured: 1 GB per 10 s, 2 GB left
    assert eta.status().startswith("hashes 3/3 71% ETA ~20 s")


def test_linear_eta():
    clock = Clock()
    eta = LinearEta(clock)
    assert eta.status(0, 100) is None
    clock.t = 10.0
    assert eta.status(25, 100) == "25% ETA ~30 s"


def test_progress_line_modes():
    out = io.StringIO()
    line = ProgressLine(True, out, Clock())
    line.show("a", force=True)
    line.show("b")  # throttled
    assert out.getvalue() == "progress: a\n"
    quiet = io.StringIO()
    ProgressLine(False, quiet).show("x", force=True)  # not a terminal: nothing
    assert quiet.getvalue() == ""


def test_gui_splits_eta():
    pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
    from analizator.gui.background import elapsed, split_eta

    assert split_eta("12 artifacts (yara 3/4 45% ETA ~3 min)") == ("12 artifacts (yara 3/4)", 45, "~3 min")
    assert split_eta("1.00 of 4.00 GiB 25% ETA ~30 s") == ("1.00 of 4.00 GiB", 25, "~30 s")
    assert split_eta("3 artifacts (detectors)") == ("3 artifacts (detectors)", None, None)
    assert elapsed(65) == "1:05" and elapsed(3725) == "1:02:05"
