"""Observational scan watchdog. Never controls the workers or opens evidence."""
import time
from collections.abc import Callable

import psutil

REPORT_LATE = 30
STALL_AFTER = 120
MIN_CPU_CORES = 0.02


class ScanHealth:
    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self.clock = clock
        self.last_work = clock()
        self.counters = ""
        self.waiting: set[int] = set()
        self._checklist: dict[str, str] = {}
        self._cpu: dict[tuple[int, float], float] = {}
        self._sampled: float | None = None
        self.cpu: float | None = None
        self.children: int | None = None

    @property
    def age(self) -> int:
        return max(0, int(self.clock() - self.last_work))

    def observe_text(self, counters: str) -> None:
        if counters and counters != self.counters:
            self.counters = counters
            self.last_work = self.clock()

    def observe(self, event: dict) -> None:
        if "lane" in event:
            (self.waiting.add if event["waiting"] else self.waiting.discard)(event["lane"])
            return
        if "work" in event:
            self.last_work = self.clock()
            return
        if "rows" in event:
            self.waiting.clear()
            state = dict(event["rows"])
        elif "state" in event:
            state = {**self._checklist, event["name"]: event["state"]}
        else:
            return
        if state != self._checklist:
            self._checklist = state
            self.last_work = self.clock()

    def sample(self, pid: int) -> None:
        if pid <= 0:
            return
        now = self.clock()
        previous, stamp = self._cpu, self._sampled
        current: dict[tuple[int, float], float] = {}
        self.cpu, self.children = None, None
        try:
            root = psutil.Process(pid)
            children = root.children(recursive=True)
            self.children = len(children)
            for proc in (root, *children):
                with proc.oneshot():
                    times = proc.cpu_times()
                    current[proc.pid, proc.create_time()] = times.user + times.system
        except (OSError, psutil.Error):
            # A process can exit during sampling; incomplete data is not evidence of idleness.
            current.clear()
        if stamp is not None and 0 < now - stamp <= 15 and current and current.keys() == previous.keys():
            self.cpu = sum(max(0.0, used - previous[key]) for key, used in current.items()) / (now - stamp)
        self._cpu, self._sampled = current, now

    def state(self) -> str:
        if self.age < STALL_AFTER:
            return "recent"
        if self.cpu is None:
            return "unknown"
        return "busy" if self.cpu >= MIN_CPU_CORES else "idle"
