"""Small monotonic stopwatch for a single disk scan attempt."""
import re
import time
from collections.abc import Callable, Mapping

MAX_STAGES = 128
_NAME = re.compile(r"[a-z][a-z0-9_]{0,47}")
_STATES = frozenset({"done", "reused", "skipped", "active", "interrupted", "not_run"})
Stage = tuple[str, str, int | None]
Timing = tuple[int, tuple[Stage, ...]]


class StageTimes:
    def __init__(self, clock: Callable[[], int] = time.monotonic_ns) -> None:
        self.clock = clock
        self.started = clock()
        self.stages: dict[str, str] = {}
        self.active: dict[str, int] = {}
        self.spent: dict[str, int] = {}

    def _stop(self, name: str, now: int) -> None:
        if (start := self.active.pop(name, None)) is not None:
            self.spent[name] = self.spent.get(name, 0) + max(0, now - start)

    def plan(self, states: Mapping[str, str]) -> None:
        now = self.clock()
        for name in tuple(self.active):
            self._stop(name, now)
        self.stages = {name: ("reused" if state == "done" and name not in self.spent else state)
                       for name, state in states.items()}

    def mark(self, name: str, state: str) -> None:
        if name not in self.stages or self.stages[name] in ("done", "reused", "skipped"):
            return
        now = self.clock()
        if state == "active":
            self.active.setdefault(name, now)
        elif state in ("done", "skipped"):
            self._stop(name, now)
        self.stages[name] = state

    def snapshot(self, *, end: int | None = None, finished: str | None = None) -> Timing:
        now = self.clock() if end is None else end
        stages = []
        for name, state in self.stages.items():
            value = self.spent.get(name)
            if (start := self.active.get(name)) is not None:
                value = (value or 0) + max(0, now - start)
            if name == finished:
                state = "done"
            elif state in ("active", "processed"):
                state = "interrupted" if end is not None else "active"
            elif state == "pending":
                state = "interrupted" if value is not None and end is not None else "not_run"
            stages.append((name, state, None if value is None else value // 1_000_000))
        return max(0, now - self.started) // 1_000_000, tuple(stages)


def decode_timing(value: object) -> Timing | None:
    """An old or invalid optional audit field cannot block safe old history."""
    if type(value) is not list or len(value) != 2:
        return None
    total, rows = value
    if type(total) is not int or not 0 <= total < 2**53 or type(rows) is not list or len(rows) > MAX_STAGES:
        return None
    stages = []
    seen = set()
    for row in rows:
        if type(row) is not list or len(row) != 3:
            return None
        name, state, ms = row
        if (type(name) is not str or not _NAME.fullmatch(name) or name in seen
                or type(state) is not str or state not in _STATES
                or (ms is not None and (type(ms) is not int or not 0 <= ms <= total))):
            return None
        stages.append((name, state, ms))
        seen.add(name)
    return total, tuple(stages)
