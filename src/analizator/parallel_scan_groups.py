"""Consume independent isolated detector groups in stable checkpoint order."""
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from queue import Empty, Full, Queue
from threading import Lock
from typing import Any

from analizator.contracts.types import Artifact
from analizator.worker.open_progress import OpenProgress, current_progress

ArtifactSink = Callable[[Artifact], None]
ProgressSink = Callable[[dict[str, Any]], None]
Group = Callable[[ArtifactSink, ProgressSink], list[str]]
QUEUE_LIMIT = 4
QUEUE_WARNING_POLLS = 10


def run(groups: Sequence[Group], sink: ArtifactSink, begin: Callable[[], ProgressSink],
        on_result: Callable[[list[str]], None], *, observe: Callable[[int, dict[str, Any]], None] | None = None,
        preview: Callable[[Artifact], Artifact | None] | None = None, preview_groups: int | None = None,
        preview_from: int = 0) -> None:
    """Finish output in scan order; cancel siblings on error; leave case writes with the caller."""
    if len(groups) < 2:
        raise ValueError("parallel scan requires at least two groups")
    control = OpenProgress(parent=current_progress())
    channels = [Queue[tuple[str, Any]](maxsize=QUEUE_LIMIT) for _ in groups]

    pending: dict[int, dict[str, Any]] = {}
    plans: dict[int, dict[str, Any]] = {}
    progress_lock = Lock()

    def produce(index: int, task: Group, channel: Queue[tuple[str, Any]]) -> None:
        def emit(kind: str, data: Any) -> None:
            waits = 0
            try:
                while not control.cancelled():
                    try:
                        channel.put((kind, data), timeout=0.1)
                        return
                    except Full:
                        waits += 1
                        if observe is not None and waits == QUEUE_WARNING_POLLS:
                            observe(index, {"phase": "queue", "waiting": True})
                raise RuntimeError("detector group cancelled")
            finally:
                if observe is not None and waits >= QUEUE_WARNING_POLLS:
                    observe(index, {"phase": "queue", "waiting": False})

        def update(p: dict[str, Any]) -> None:
            if p.get("phase") == "queue":
                return  # Only the supervisor can report pressure on its output queues.
            if observe is not None:
                observe(index, p)  # UI only; authoritative completions still drain in checkpoint order.
            if p.get("phase") in ("plan", "count", "step"):
                # Slow earlier groups must not stall others just to display progress bars.
                with progress_lock:
                    if p["phase"] == "plan":
                        plans[index] = p
                        pending.pop(index, None)
                    else:
                        pending[index] = p
            else:
                emit("progress", p)

        def artifact(a: Artifact) -> None:
            if preview is not None and index >= preview_from and (preview_groups is None or index < preview_groups):
                a = preview(a) or a
            emit("artifact", a)

        with control.track():
            warnings = task(artifact, update)
        emit("finished", warnings)

    with ThreadPoolExecutor(max_workers=len(groups), thread_name_prefix="disk-detector") as pool:
        futures = [pool.submit(produce, i, task, channels[i]) for i, task in enumerate(groups)]
        try:
            for i, (channel, future) in enumerate(zip(channels, futures, strict=True)):
                progress = begin()
                while True:
                    if control.cancelled():
                        raise RuntimeError("detector groups cancelled")
                    with progress_lock:
                        plan = plans.pop(i, None)
                        latest = pending.pop(i, None)
                    if plan is not None:
                        progress(plan)
                    if latest is not None:
                        progress(latest)
                    try:
                        kind, payload = channel.get(timeout=0.05)
                    except Empty:
                        # A failure in a later lane must not wait behind ordered results.
                        for sibling in futures:
                            if sibling.done() and sibling.exception() is not None:
                                sibling.result()
                        if future.done():
                            future.result()
                            if channel.empty():
                                raise ValueError("detector group ended without a final result") from None
                        continue
                    if kind == "artifact":
                        sink(payload)
                    elif kind == "progress":
                        progress(payload)
                    else:
                        future.result()
                        on_result(payload)
                        break
        finally:
            control.cancel()


def divide(detectors: list[str], workers: int) -> list[list[str]]:
    """Contiguous groups retain the sequential engine order, including shell/cron pairing."""
    from analizator.worker.tasks.fs_scan import scan_steps

    units = [[name, "cron"] if name == "shellhistory" and "cron" in detectors else [name]
             for name in dict.fromkeys(scan_steps(detectors))]
    count = min(max(1, workers), len(units))
    if not count:
        return []
    width, extra = divmod(len(units), count)
    groups = []
    offset = 0
    for i in range(count):
        size = width + (i < extra)
        groups.append([name for unit in units[offset:offset + size] for name in unit])
        offset += size
    return groups
