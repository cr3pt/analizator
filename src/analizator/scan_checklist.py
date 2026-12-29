"""Small, authenticated GUI progress channel; no evidence text or audit writes."""
import json
import os
import re
import time
from collections.abc import Iterable
from threading import Lock
from typing import Any

from analizator.cli_output import stderr_line
from analizator.scan_eta import check
from analizator.scan_timing import MAX_STAGES, StageTimes, Timing

CHANNEL = "ANALIZATOR_SCAN_CHECKLIST"
_STATES = frozenset({"pending", "active", "processed", "done", "skipped"})
_NAME = re.compile(r"[a-z][a-z0-9_]{0,47}")
_PREFIX = re.compile(r"steps-[0-9a-f]{32}:")
MAX_PROCESS_SLOTS = 4096
PROGRESS_INTERVAL = 5.0
MAX_MESSAGE = 8192


def _valid_slots(value: Any) -> bool:
    return type(value) is int and 1 <= value <= MAX_PROCESS_SLOTS


def _valid_discovery(event: dict[str, Any]) -> bool:
    name, walked, candidates, enumerating = (event.get(k) for k in ("name", "walked", "candidates", "enumerating"))
    return (type(name) is str and bool(_NAME.fullmatch(name)) and type(walked) is int
            and type(candidates) is int and 0 <= candidates <= walked < 2**62 and type(enumerating) is bool)


def decode(text: str) -> dict[str, Any] | None:
    if len(text) > MAX_MESSAGE:
        return None
    try:
        event = json.loads(text)
    except (ValueError, RecursionError):
        return None
    if type(event) is not dict:
        return None

    def valid_pair(name: Any, state: Any) -> bool:
        return type(name) is str and bool(_NAME.fullmatch(name)) and type(state) is str and state in _STATES

    if set(event) == {"ram_used", "ram_capacity", "ram_size", "ram_failures"}:
        if (all(type(v) is int and 0 <= v < 2**63 for v in event.values())
                and 0 < event["ram_capacity"] <= event["ram_size"]
                and event["ram_used"] <= event["ram_capacity"]):
            return event
        return None
    if event == {"work": True} and type(event["work"]) is bool:
        return event
    if (set(event) in ({"lane", "waiting"}, {"lane", "waiting", "name"})
            and type(event["lane"]) is int and 0 <= event["lane"] < MAX_STAGES
            and type(event["waiting"]) is bool
            and ("name" not in event or (event["waiting"] and valid_pair(event["name"], "active")))):
        return event
    if set(event) == {"name", "walked", "candidates", "enumerating"} and _valid_discovery(event):
        return event
    if set(event) == {"rows"}:
        rows = event["rows"]
        if (type(rows) is list and 0 < len(rows) <= MAX_STAGES
                and all(type(pair) is list and len(pair) == 2 and valid_pair(*pair) for pair in rows)
                and len({name for name, _ in rows}) == len(rows)):
            return event
    if set(event) == {"name", "state"} and valid_pair(event["name"], event["state"]):
        return event
    if (set(event) == {"name", "state", "process_slots"} and valid_pair(event["name"], event["state"])
            and event["state"] == "active" and _valid_slots(event["process_slots"])):
        return event
    return None


class Checklist:
    def __init__(self) -> None:
        prefix = os.environ.get(CHANNEL, "")
        self.prefix = prefix if _PREFIX.fullmatch(prefix) else ""
        self._states: dict[str, str] = {}
        self._times = StageTimes()
        self._lanes: dict[int, tuple[str, ...]] = {}
        self._lane_routes: dict[int, tuple[str, ...]] = {}
        self._lane_slots: dict[int, int] = {}
        self._lane_stage: dict[int, str] = {}
        self._active_slots: dict[str, int] = {}
        self._walked: dict[str, int] = {}
        self._lock = Lock()
        self._counters: dict[int, tuple[int, int, int]] = {}
        self._last_work = float("-inf")

    @property
    def enabled(self) -> bool:
        return bool(self.prefix)

    def _emit(self, event: dict[str, Any]) -> None:
        if self.enabled:
            stderr_line(self.prefix + json.dumps(event, separators=(",", ":"), ensure_ascii=True))

    def image_ram(self, used: int, capacity: int, logical: int, failures: int) -> None:
        with self._lock:
            self._emit({"ram_used": used, "ram_capacity": capacity, "ram_size": logical, "ram_failures": failures})

    def plan(self, names: Iterable[str], *, done: Iterable[str] = (), skipped: Iterable[str] = ()) -> None:
        finished, absent = set(done), set(skipped)
        with self._lock:
            self._states = {name: "done" if name in finished else "skipped" if name in absent else "pending"
                            for name in names}
            self._times.plan(self._states)
            self._lanes.clear()
            self._lane_slots.clear()
            self._lane_routes.clear()
            self._lane_stage.clear()
            self._active_slots.clear()
            self._walked.clear()
            self._counters.clear()
            self._last_work = float("-inf")
            self._emit({"rows": list(self._states.items())})

    def _mark(self, name: str, state: str, process_slots: int | None = None) -> None:
        old = self._states.get(name)
        if old is None or old in ("done", "skipped") or (old == "processed" and state == "active"):
            return
        slots = process_slots if state == "active" and _valid_slots(process_slots) else None
        if old == state and (slots is None or slots == self._active_slots.get(name)):
            return
        self._states[name] = state
        self._times.mark(name, state)
        event: dict[str, Any] = {"name": name, "state": state}
        if slots is not None:
            self._active_slots[name] = slots
            event["process_slots"] = slots
        else:
            self._active_slots.pop(name, None)
        self._emit(event)

    def mark(self, name: str, state: str, *, process_slots: int | None = None) -> None:
        with self._lock:
            self._mark(name, state, process_slots)

    def timing(self, *, finished: str | None = None) -> Timing:
        with self._lock:
            return self._times.snapshot(end=self._times.clock(), finished=finished)

    def observe(self, lane: int, update: dict[str, Any], *, worker_only: bool = True) -> None:
        with self._lock:
            if update.get("phase") == "discovery":
                if self.enabled:
                    self._discover(update)
                return
            if update.get("phase") == "queue":
                if worker_only:
                    waiting = update["waiting"]
                    name = self._lane_stage.get(lane)
                    self._emit({"lane": lane, "waiting": waiting,
                                **({"name": name} if waiting and name in self._states else {})})
                return
            event = check(update)
            if self.enabled and event is not None and event["phase"] in ("step", "count"):
                sample = event.get("step", -1), event["files"], event.get("bytes", 0)
                old = self._counters.get(lane)
                if old != sample:
                    now = time.monotonic()
                    if (sample[1] or sample[2]) and now - self._last_work >= PROGRESS_INTERVAL:
                        self._emit({"work": True})
                        self._last_work = now
                    self._counters[lane] = sample
            if event is not None and event["phase"] == "plan":
                from analizator.scan_priority import valid_header_routes

                self._lanes[lane] = tuple(event["steps"])
                routes = event.get("header_routes")
                self._lane_routes[lane] = tuple(routes) if valid_header_routes(routes) else ()
                self._lane_stage.pop(lane, None)
                slots = event.get("process_slots", 1)
                self._lane_slots[lane] = slots if _valid_slots(slots) else 1
                self._counters.pop(lane, None)
            elif event is not None and event["phase"] == "step":
                steps, step = self._lanes.get(lane, ()), event["step"]
                if 0 <= step < len(steps):
                    self._lane_stage[lane] = steps[step]
                    self._mark(steps[step], "active", self._lane_slots.get(lane))
                    if steps[step] == "signatures":
                        for route in self._lane_routes.get(lane, ()):
                            self._mark(route, "active")  # not another process pool
            elif worker_only and update.get("phase") == "complete" and type(update.get("name")) is str:
                if update["name"] in self._lanes.get(lane, ()):
                    self._mark(update["name"], "processed")

    def _discover(self, update: dict[str, Any]) -> None:
        if not _valid_discovery(update) or self._states.get(update["name"]) != "active":
            return
        name, walked = update["name"], update["walked"]
        if walked > self._walked.get(name, 0):
            self._walked[name] = walked
            now = time.monotonic()
            if now - self._last_work >= PROGRESS_INTERVAL:
                self._last_work = now
                self._emit({"work": True})
        self._emit({k: update[k] for k in ("name", "walked", "candidates", "enumerating")})
