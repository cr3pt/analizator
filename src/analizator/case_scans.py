"""Offline case scan history from paired, verified audit records."""
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from analizator.audit import verify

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

    def disk_source(self) -> list[Any] | None:
        if self.mode not in ("full", "preliminary") or self.partition is None:
            return None
        return [self.path, self.partition, self.volume, self.snapshot, self.shadow]


def _integer(value: object, default: Any = None) -> Any:
    return value if type(value) is int and 0 <= value < 2**63 else default


def _count(value: object) -> int | None:
    if type(value) is not dict or not all(_integer(n) is not None for n in value.values()):
        return None
    return sum(value.values())


def read(case: Path) -> tuple[tuple[ScanRun, ...], bool]:
    """Newest saved runs. No evidence access, and no completion guessed from artifacts."""
    from analizator.commands_fs import SCAN_DETECTORS

    allowed = {name for _, name in SCAN_DETECTORS} | {"hashes", "yara", "clamav"}
    starts = {}
    finished: deque[ScanRun] = deque(maxlen=_MAX_RUNS)

    def visit(_n, event):
        details = event.details
        path, when, action = event.target, event.ts_ns, event.action
        if type(details) is not dict or type(path) is not str or not path or _integer(when) is None:
            return
        if action == "memory_scan_done":
            errors = _integer(details.get("errors"))
            if errors is None:
                return
            finished.append(ScanRun(when, path, "memory", "partial" if errors else "complete",
                                    (), None, 0, None, None, _count(details.get("counts")), errors))
            return
        if action not in ("scan_start", "scan_done"):
            return
        ident = details.get("run_id")
        if type(ident) is not str or not 1 <= len(ident) <= 64:
            return
        key = path, ident
        if action == "scan_start":
            if len(starts) >= _MAX_STARTS:
                del starts[next(iter(starts))]
            starts[key] = details
            return
        scope = starts.pop(key, None)
        if scope is None or (status := details.get("status")) not in ("complete", "partial"):
            return
        names = scope.get("detectors")
        detectors = (tuple(dict.fromkeys(n for n in names if type(n) is str and n in allowed))
                     if type(names) is list else ())
        snapshot = scope.get("snapshot")
        finished.append(ScanRun(when, path, "preliminary" if scope.get("preliminary") is True else "full",
                                status, detectors, _integer(scope.get("partition")), _integer(scope.get("volume"), 0),
                                snapshot if type(snapshot) is str and len(snapshot) <= 1024 else None,
                                _integer(scope.get("shadow")), _count(details.get("artifacts")),
                                _integer(details.get("errors"))))

    try:
        checked = verify(str(case / "audit.jsonl"), on_event=visit)
    except (OSError, ValueError, RecursionError):
        return (), False
    return (tuple(reversed(finished)), True) if checked.ok else ((), False)
