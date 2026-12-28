# FILE: src/analizator/scan_eta.py
"""Time left of a scan (CLI `scan --progress` and the GUI status bar), from fs_progress reports.

The worker counts files and bytes first, then reports each step (one detector walk). Walk steps
are timed per file: the average of the steps done so far, or the counting walk before the first
one. Content steps (YARA, ClamAV, hashes) read file bytes: the running step uses its own measured
rate, later ones a default rate per step. Reports come from the worker, so check() drops any that
does not have the expected shape.
"""
import re
import time
from collections.abc import Callable
from typing import Any

# bytes/s of a content step before it has run for MIN_SAMPLE seconds
CONTENT_RATE = {"yara": 150e6, "clamav": 40e6, "hashes": 300e6}
SPECIAL_RATES = {*CONTENT_RATE, "signatures"}
MIN_SAMPLE = 2.0
MAX_STEPS = 256
_NAME = re.compile(r"[a-z][a-z0-9_]{0,31}")
_COUNT_LIMIT = 1 << 62


def _count(v: Any) -> bool:
    return type(v) is int and 0 <= v < _COUNT_LIMIT


def check(d: Any) -> dict[str, Any] | None:
    """The report if it has the shape fs_progress sends, else None."""
    if not isinstance(d, dict):
        return None
    phase = d.get("phase")
    if phase == "count" and _count(d.get("files")):
        return d
    if phase == "step" and _count(d.get("step")) and _count(d.get("files")) and _count(d.get("bytes")):
        return d
    steps, secs = d.get("steps"), d.get("seconds")
    if phase == "plan" and _count(d.get("files")) and _count(d.get("bytes")) and type(steps) is list \
            and len(steps) <= MAX_STEPS and all(type(s) is str and _NAME.fullmatch(s) for s in steps) \
            and secs is not None and type(secs) in (int, float) and 0 <= secs < 1e9:
        return d
    return None


def fmt_left(seconds: float) -> str:
    """~2 h 05 min, ~14 min, ~40 s; whole minutes past ten minutes, 10 s steps below a minute."""
    s = max(0, round(seconds))
    if s >= 3600:
        return f"~{s // 3600} h {s % 3600 // 60:02d} min"
    if s >= 600:
        return f"~{round(s / 60)} min"
    if s >= 60:
        return f"~{s // 60} min {s % 60 // 10 * 10:02d} s"
    return "<10 s" if s < 10 else f"~{s // 10 * 10} s"


class ScanEta:
    """later: steps the parent runs after the worker's own (e.g. hashes after the detectors)."""

    def __init__(self, later: list[str] | None = None, clock: Callable[[], float] = time.monotonic,
                 *, estimate: bool = True) -> None:
        self.estimate = estimate
        self.later, self.clock = list(later or []), clock
        self.start: float | None = None
        self.steps: list[str] = []
        self.files = self.bytes = self.counted = 0
        self.indexed = False
        self.skipped = 0  # signature entries already committed before resume
        self.count_rate = 0.0  # files/s of the counting walk
        self.cur, self.cur_files, self.cur_bytes, self.cur_start = -1, 0, 0, 0.0
        self.walk_files, self.walk_time = 0, 0.0  # finished walk steps

    def feed(self, d: Any, base: int = 0) -> None:
        """One report; base = index in self.steps of the reporting run's first step."""
        d = check(d)
        if d is None:
            return
        now = self.clock()
        if self.start is None:
            self.start = now
        if d["phase"] == "count":
            self.counted = d["files"]
        elif d["phase"] == "plan":
            if not self.steps:
                self.steps = d["steps"] + self.later
            self.indexed = d.get("indexed") is True
            self.files, self.bytes = d["files"], d["bytes"]
            self.count_rate = d["files"] / max(d["seconds"], 1e-3)
        elif self.steps and base + d["step"] < len(self.steps):
            self._at(base + d["step"], d["files"], d["bytes"], now)

    def _at(self, step: int, files: int, size: int, now: float) -> None:
        if step != self.cur:
            if 0 <= self.cur and self.steps[self.cur] not in SPECIAL_RATES:
                self.walk_files += self.cur_files
                self.walk_time += now - self.cur_start
            self.cur, self.cur_start = step, now
        self.cur_files, self.cur_bytes = files, size

    def _walk_rate(self, now: float) -> float:
        files, secs = self.walk_files, self.walk_time
        if 0 <= self.cur < len(self.steps) and self.steps[self.cur] not in SPECIAL_RATES:
            files, secs = files + self.cur_files, secs + now - self.cur_start
        if secs >= MIN_SAMPLE and files > 0:
            return files / secs
        # Initial traversal includes filesystem I/O. Cached passes only visit Python objects.
        if self.indexed:
            return 250_000.0
        return self.count_rate

    def _step_left(self, i: int, now: float, walk_rate: float) -> float:
        name = self.steps[i]
        files, size = (self.cur_files, self.cur_bytes) if i == self.cur else (0, 0)
        files_left, bytes_left = max(self.files - files, 0), max(self.bytes - size, 0)
        walk = files_left / walk_rate if walk_rate > 0 else 0.0
        if name == "signatures":
            # Header I/O is not representative of the following metadata-only passes.
            done = files - self.skipped
            elapsed = now - self.cur_start
            if i == self.cur and done > 0 and elapsed >= MIN_SAMPLE:
                return files_left * elapsed / done
            return max(0, self.files - max(files, self.skipped)) / self.count_rate if self.count_rate else 0.0
        if name not in CONTENT_RATE:
            return walk
        ran = now - self.cur_start
        if i == self.cur and ran >= MIN_SAMPLE and size > 0:
            return bytes_left * ran / size
        return walk + bytes_left / CONTENT_RATE[name]

    def remaining(self) -> float | None:
        """Seconds left, None before the plan."""
        if not self.steps:
            return None
        now = self.clock()
        rate = self._walk_rate(now)
        return sum(self._step_left(i, now, rate) for i in range(max(self.cur, 0), len(self.steps)))

    def status(self) -> str | None:
        """'<step> i/n NN% ETA ~3 min', 'counting files: n' or None (nothing reported yet)."""
        if self.start is None:
            return None
        if not self.steps:
            return f"counting files: {self.counted}"
        i = min(max(self.cur, 0), len(self.steps) - 1)
        if not self.estimate or not self.files:
            return f"{self.steps[i]} · {self.cur_files} entries"
        left = self.remaining() or 0.0
        done = self.clock() - self.start
        pct = min(99, int(100 * done / (done + left))) if done + left > 0 else 0
        return f"{self.steps[i]} {i + 1}/{len(self.steps)} {pct}% ETA {fmt_left(left)}"


class LinearEta:
    """One pass over `total` units (memory dump scan): rate measured since the first report."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self.clock = clock
        self.first: tuple[float, int] | None = None

    def status(self, done: int, total: int) -> str | None:
        """'NN% ETA ~t' once MIN_SAMPLE seconds of progress were seen, else None."""
        now = self.clock()
        if self.first is None:
            self.first = (now, done)
        t0, d0 = self.first
        if total <= 0 or now - t0 < MIN_SAMPLE or done <= d0:
            return None
        left = max(total - done, 0) * (now - t0) / (done - d0)
        return f"{min(99, 100 * done // total)}% ETA {fmt_left(left)}"
