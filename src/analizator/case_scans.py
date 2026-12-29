"""Offline case scan history from paired, verified audit records."""
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from analizator.audit import verify
from analizator.scan_timing import Timing, decode_timing

_MAX_RUNS = 100
_MAX_STARTS = 4096


@dataclass(frozen=True)
class ScanRun:
    when: int
    path: str
    mode: str
    status: str
    detectors: tuple[str, ...]
    partition: int | None
    volume: int
    snapshot: str | None
    shadow: int | None
    artifacts: int | None
    warnings: int | None
    timing: Timing | None = None
    source_id: str | None = None
    warning_details: tuple[str, ...] | None = None

    def disk_source(self) -> list[Any] | None:
        if self.mode not in ("full", "preliminary") or self.partition is None:
            return None
        return [self.path, self.partition, self.volume, self.snapshot, self.shadow]


DEEP_STANDARD = ("browsers", "evtx", "journal", "winactivity")


def valid_deep_covered(value: object) -> bool:
    return type(value) is list and value == [name for name in DEEP_STANDARD if name in value]


def standard_for_scope(runs: tuple[ScanRun, ...], scope: tuple[Any, ...],
                       source_id: str | None = None) -> bool:
    """A finalized standard disk scan for this exact view, not a deep or memory scan."""
    return any(run.detectors and run.disk_source() == list(scope)
               and (source_id is None or run.source_id is None or run.source_id == source_id)
               for run in runs)


def deep_covered(runs: tuple[ScanRun, ...], scope: tuple[Any, ...], source_id: str) -> tuple[str, ...]:
    """Only trusted, completed stages of the same fingerprint may exclude named sources.

    History without a fingerprint or stage timing can qualify a user to start
    DEEP SEARCH, but cannot prove enough to skip parsing any standard sources.
    """
    finished = set()
    for run in runs:
        if (run.disk_source() != list(scope) or run.source_id != source_id or run.status != "complete"
                or run.warnings != 0 or run.timing is None):
            continue
        stages = {name for name, state, _ in run.timing[1] if state in ("done", "reused")}
        finished.update(name for name in run.detectors
                        if name in stages or {f"{name}_unrecognized", f"{name}_recognized"} <= stages)
    return tuple(name for name in DEEP_STANDARD if name in finished)


def _integer(value: object, default: Any = None) -> Any:
    return value if type(value) is int and 0 <= value < 2**63 else default


def _count(value: object) -> int | None:
    if type(value) is not dict or not all(_integer(n) is not None for n in value.values()):
        return None
    return sum(value.values())


def warning_texts(details: dict[str, Any]) -> tuple[str, ...] | None:
    texts = details.get("warning_details")
    if type(texts) is list and all(type(text) is str for text in texts):
        return tuple(texts)
    return None


def read(case: Path, *, latest_only: bool = False, ignore_supplements: bool = False,
         include_warning_details: bool = False) -> tuple[tuple[ScanRun, ...], bool]:
    """Newest saved runs. No evidence access, and no completion guessed from artifacts."""
    from analizator.commands_fs import SCAN_DETECTORS

    allowed = {name for _, name in SCAN_DETECTORS} | {"hashes", "yara", "clamav", "deep_browsers", "deep_formats"}
    starts = {}
    latest: dict[tuple[Any, ...], tuple[str, str]] = {}
    finished_keys: deque[tuple[str, str] | None] = deque(maxlen=_MAX_RUNS)
    finished: deque[ScanRun] = deque(maxlen=_MAX_RUNS)

    def source(path, details):
        snapshot = details.get("snapshot")
        return (path, _integer(details.get("partition")), _integer(details.get("volume"), 0),
                snapshot if type(snapshot) is str and len(snapshot) <= 1024 else None,
                _integer(details.get("shadow")))

    def visit(_n, event):
        details = event.details
        path, when, action = event.target, event.ts_ns, event.action
        if type(details) is not dict or type(path) is not str or not path or _integer(when) is None:
            return
        if action == "memory_scan_done":
            errors = _integer(details.get("errors"))
            if errors is None:
                return
            finished_keys.append(None)
            finished.append(ScanRun(when, path, "memory", "partial" if errors else "complete",
                                    (), None, 0, None, None, _count(details.get("counts")), errors))
            return
        outcomes = ("scan_failed", "scan_cancelled") if include_warning_details and not latest_only else ()
        if action not in ("scan_start", "scan_done", *outcomes):
            return
        ident = details.get("run_id")
        if type(ident) is not str or not 1 <= len(ident) <= 64:
            return
        key = path, ident
        if action == "scan_start":
            if len(starts) >= _MAX_STARTS:
                del starts[next(iter(starts))]
            starts[key] = details
            if (latest_only and details.get("deep_search") is not True
                    and not (ignore_supplements and details.get("gui_supplement") is True)):
                loc = source(path, details)
                latest.pop(loc, None)
                if len(latest) >= _MAX_STARTS:
                    del latest[next(iter(latest))]
                latest[loc] = key
            return
        scope = starts.pop(key, None)
        statuses = ("complete", "partial") if action == "scan_done" else ("failed", "cancelled")
        if scope is None or (status := details.get("status")) not in statuses:
            return
        names = scope.get("detectors")
        detectors = (tuple(dict.fromkeys(n for n in names if type(n) is str and n in allowed))
                     if type(names) is list else ())
        snapshot = scope.get("snapshot")
        scan_source = scope.get("source_id")
        if type(scan_source) is not str or len(scan_source) != 64:
            scan_source = None
        mode = ("deep" if scope.get("deep_search") is True
                else "preliminary" if scope.get("preliminary") is True else "full")
        warning_details = warning_texts(details) if include_warning_details else None
        finished_keys.append(key)
        finished.append(ScanRun(when, path, mode,
                                status, detectors, _integer(scope.get("partition")), _integer(scope.get("volume"), 0),
                                snapshot if type(snapshot) is str and len(snapshot) <= 1024 else None,
                                _integer(scope.get("shadow")), _count(details.get("artifacts")),
                                _integer(details.get("errors")), decode_timing(details.get("timing")), scan_source,
                                warning_details))

    try:
        checked = verify(str(case / "audit.jsonl"), on_event=visit)
    except (OSError, ValueError, RecursionError):
        return (), False
    if not checked.ok:
        return (), False
    if latest_only:
        return tuple(run for run, key in zip(reversed(finished), reversed(finished_keys), strict=True)
                     if (loc := run.disk_source()) and latest.get(tuple(loc)) == key), True
    return tuple(reversed(finished)), True
