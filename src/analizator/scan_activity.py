"""Ephemeral GUI-only current files: one control byte, no case or diagnostic history."""
import json
import os
import re
from collections.abc import Callable
from contextlib import contextmanager, nullcontext
from mmap import ACCESS_READ, ACCESS_WRITE, mmap
from time import monotonic
from typing import Any

from analizator.cli_output import stderr_line
from analizator.plugins.registry import BUILTINS

GATE_ENV = "ANALIZATOR_SCAN_ACTIVITY_GATE"
CHANNEL = "ANALIZATOR_SCAN_ACTIVITY"
WORKER_ENV = "ANALIZATOR_WORKER_ACTIVITY"
CONTROL = "activity-gate"
KIND = "scan_current_file"
MAX_PATH = 768
MAX_MESSAGE = 10_000
EVERY = 0.2
MAX_EVENTS = 1_000_000
_INACTIVE = nullcontext()
ENGINES = frozenset({"hashes", *(spec.id for spec in BUILTINS if spec.activity)})
_PREFIX = re.compile(r"files-[0-9a-f]{32}:")


def open_gate(path: str, *, write: bool = False) -> mmap:
    with open(path, "r+b" if write else "rb") as file:
        return mmap(file.fileno(), 1, access=ACCESS_WRITE if write else ACCESS_READ)


def make_gate(path: str) -> mmap:
    with open(path, "xb") as file:
        file.write(b"\0")
    return open_gate(path, write=True)


def safe_path(path: str) -> str:
    # Preserve suspicious controls as visible escapes; never use this display name for I/O.
    limit = min(len(path), MAX_PATH)
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in path[:limit]) + (
        "…" if len(path) > limit else "")


def decode_event(raw: Any) -> dict[str, Any] | None:
    if type(raw) is not dict or set(raw) != {"engine", "path", "generation"}:
        return None
    engine, path, generation = raw["engine"], raw["path"], raw["generation"]
    if (type(engine) is not str or engine not in ENGINES or type(path) is not str or len(path) > MAX_PATH
            or type(generation) is not int or not 1 <= generation <= 255):
        return None
    return raw


def decode(raw: str) -> dict[str, Any] | None:
    if len(raw) > MAX_MESSAGE:
        return None
    try:
        box = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    if type(box) is not dict or type(box.get("lane")) is not int or not 0 < box["lane"] <= 2**64 - 1:
        return None
    return box if set(box) == {"lane", "event"} and decode_event(box["event"]) is not None else None


class Controller:
    """Trusted CLI's side. The worker scratch gate contains no evidence strings."""

    def __init__(self, path: str) -> None:
        self.prefix = os.environ.get(CHANNEL, "")
        if not _PREFIX.fullmatch(self.prefix):
            raise ValueError("invalid GUI activity channel")
        self.gui = open_gate(os.environ[GATE_ENV])
        try:
            self.local = make_gate(path)
        except OSError:
            self.gui.close()
            raise
        self.local[0] = self.gui[0]
        self.last = 0.0
        self.last_generation = 0
        self.last_engine = ""

    def sync(self) -> None:
        generation = self.gui[0]
        if self.local[0] != generation:
            self.local[0] = generation

    def emit(self, lane: int, data: Any) -> None:
        event = decode_event(data)
        if event is None or self.gui[0] != event["generation"]:
            return
        now = monotonic()
        if event["path"]:
            if now - self.last < EVERY / 2:
                return
            self.last, self.last_generation, self.last_engine = now, event["generation"], event["engine"]
        elif event["generation"] != self.last_generation or event["engine"] != self.last_engine:
            return
        else:
            self.last_generation = 0
        stderr_line(self.prefix + json.dumps({"lane": lane, "event": event}, ensure_ascii=True))

    def close(self, lane: int) -> None:
        try:
            if self.last_generation:
                self.emit(lane, {"generation": self.last_generation, "engine": self.last_engine, "path": ""})
        finally:
            self.local.close()
            self.gui.close()


class Activity:
    """Worker scope for actual file work. Disabled is one byte test; no files are collected."""

    def __init__(self, gate: mmap, emit: Callable[[dict[str, Any]], None]) -> None:
        self.gate, self.emit = gate, emit
        self.last = 0.0

    def span(self, engine: str, path: str):
        generation = self.gate[0]
        if not generation:
            return _INACTIVE
        now = monotonic()
        if now - self.last < EVERY:
            return _INACTIVE
        self.last = now
        return self._reported(engine, path[:MAX_PATH - 1] + "…" if len(path) > MAX_PATH else path, generation)

    @contextmanager
    def _reported(self, engine: str, path: str, generation: int):
        if self.gate[0] != generation:
            yield
            return
        self.emit({"engine": engine, "path": path, "generation": generation})
        try:
            yield
        finally:
            if self.gate[0] == generation:
                self.emit({"engine": engine, "path": "", "generation": generation})


def span(activity: Activity | None, engine: str, path: str):
    return _INACTIVE if activity is None else activity.span(engine, path)
