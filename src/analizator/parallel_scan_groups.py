"""Schedule independent isolated detector groups under one resource budget."""
from collections.abc import Callable, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from queue import Empty, Full, Queue, SimpleQueue
from threading import Event, Lock
from typing import Any

from analizator.contracts.types import Artifact
from analizator.plugins.registry import BUILTINS
from analizator.worker.open_progress import OpenProgress, current_progress

ArtifactSink = Callable[[Artifact], None]
ProgressSink = Callable[[dict[str, Any]], None]
Group = Callable[[ArtifactSink, ProgressSink], list[str]]
Consumer = tuple[ArtifactSink, ProgressSink, Callable[[list[str]], None]]
Resources = tuple[int, int]  # process slots, reserved bytes
QUEUE_LIMIT = 4
QUEUE_WARNING_POLLS = 10


@dataclass(frozen=True)
class ElasticGroup:
    """A file stage can start with a smaller pool instead of blocking the queue."""

    make: Callable[[int], Group]
    minimum: int = 2


def run(groups: Sequence[Group | ElasticGroup], sink: ArtifactSink, begin: Callable[[], ProgressSink],
        on_result: Callable[[list[str]], None], *, observe: Callable[[int, dict[str, Any]], None] | None = None,
        preview: Callable[[Artifact], Artifact | None] | None = None, preview_groups: int | None = None,
        preview_from: int = 0, capacity: Resources | None = None,
        costs: Sequence[Resources] | None = None,
        ready: Callable[[int], Consumer] | None = None) -> None:
    """Drain on the caller thread; a stage-aware consumer can commit independently."""
    if len(groups) < 2:
        raise ValueError("parallel scan requires at least two groups")
    slots, memory = capacity or (len(groups), 0)
    weights = tuple(costs) if costs is not None else ((1, 0),) * len(groups)
    if len(weights) != len(groups) or any(
        not 1 <= cores <= slots or not 0 <= size <= memory
        or (isinstance(job, ElasticGroup) and (not 1 <= job.minimum <= cores or size % cores))
        for job, (cores, size) in zip(groups, weights, strict=True)
    ):
        raise ValueError("detector job exceeds the scan budget")
    # Limit unpublished later jobs as well as running processes. Ordered commit
    # must not turn a slow first job into unbounded buffered results.
    lookahead = min(len(groups), 2 * slots)
    control = OpenProgress(parent=current_progress())
    channels = [Queue[tuple[str, Any]](maxsize=QUEUE_LIMIT) for _ in groups]

    pending: dict[int, dict[str, Any]] = {}
    plans: dict[int, dict[str, Any]] = {}
    progress_lock = Lock()
    wake = Event()

    def produce(index: int, task: Group, channel: Queue[tuple[str, Any]]) -> list[str]:
        def emit(kind: str, data: Any) -> None:
            waits = 0
            try:
                while not control.cancelled():
                    try:
                        channel.put((kind, data), timeout=0.1)
                        if ready is not None:
                            wake.set()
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
                observe(index, p)  # UI only; authoritative completions go through the caller.
            if p.get("phase") == "discovery":
                return  # discovery changes no evidence results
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
            if control.cancelled():
                raise RuntimeError("detector group cancelled")
            return task(artifact, update)

    with ThreadPoolExecutor(max_workers=min(slots, len(groups)), thread_name_prefix="disk-detector") as pool:
        futures: dict[int, Future[list[str]]] = {}
        charged: dict[int, Resources] = {}
        finished: SimpleQueue[int] = SimpleQueue()
        next_job = used_slots = used_memory = 0

        def notify_done(index: int) -> None:
            finished.put(index)
            wake.set()

        def schedule(draining: int) -> None:
            nonlocal next_job, used_slots, used_memory
            while not finished.empty():
                index = finished.get_nowait()
                if ready is None:
                    futures[index].result()  # ordered callers fail immediately
                cores, size = charged.pop(index)
                used_slots -= cores
                used_memory -= size
            while next_job < min(len(groups), draining + lookahead):
                i = next_job
                cores, size = weights[i]
                job = groups[i]
                if isinstance(job, ElasticGroup):
                    per_slot = size // cores
                    cores = min(cores, slots - used_slots,
                                (memory - used_memory) // per_slot if per_slot else slots)
                    if cores < job.minimum:
                        break
                    size = per_slot * cores
                    task = job.make(cores)
                else:
                    if used_slots + cores > slots or used_memory + size > memory:
                        break  # do not jump ahead of the next stage
                    task = job
                future = pool.submit(produce, i, task, channels[i])
                futures[i] = future
                charged[i] = (cores, size)
                future.add_done_callback(lambda _done, index=i: notify_done(index))
                next_job += 1
                used_slots += cores
                used_memory += size

        def drain_ready(make: Callable[[int], Consumer]) -> None:
            active: dict[int, Consumer] = {}
            admitted = retired = 0
            while retired < len(groups):
                if control.cancelled():
                    raise RuntimeError("detector groups cancelled")
                wake.clear()
                schedule(retired)
                while admitted < next_job:
                    active[admitted] = make(admitted)
                    admitted += 1
                worked = False
                failure: BaseException | None = None
                for i, (write, progress, result) in list(active.items()):
                    with progress_lock:
                        plan = plans.pop(i, None)
                        latest = pending.pop(i, None)
                    if plan is not None:
                        progress(plan)
                    if latest is not None:
                        progress(latest)
                    # Keep the queues fair even if an earlier stage is producing a lot of data.
                    for _ in range(QUEUE_LIMIT):
                        try:
                            kind, payload = channels[i].get_nowait()
                        except Empty:
                            break
                        worked = True
                        (write if kind == "artifact" else progress)(payload)
                    if futures[i].done() and channels[i].empty():
                        with progress_lock:
                            if i in plans or i in pending:
                                continue
                        if (exc := futures[i].exception()) is not None:
                            failure = failure or exc
                        else:
                            result(futures[i].result())
                        del active[i]
                        retired += 1
                        worked = True
                if failure is not None:
                    raise failure
                if not worked:
                    wake.wait(0.05)

        try:
            if ready is not None:
                drain_ready(ready)
                return
            for i, channel in enumerate(channels):
                progress = begin()
                while not control.cancelled():
                    schedule(i)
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
                        future = futures.get(i)
                        if future is None or not future.done() or not channel.empty():
                            continue
                        # The producer may have published progress between the
                        # last snapshot above and its completion. Drain it too.
                        with progress_lock:
                            if i in plans or i in pending:
                                continue
                        on_result(future.result())
                        break
                    if kind == "artifact":
                        sink(payload)
                    else:
                        progress(payload)
                else:
                    raise RuntimeError("detector groups cancelled")
        finally:
            control.cancel()


_MFT_CONTEXT = frozenset(spec.id for spec in BUILTINS if spec.mft_context)


def detector_units(detectors: list[str]) -> list[list[str]]:
    """Preserve scan plan order and keep consecutive users of one MFT path map together."""
    from analizator.worker.tasks.fs_scan import scan_steps

    units: list[list[str]] = []
    for name in dict.fromkeys(scan_steps(detectors)):
        if name in _MFT_CONTEXT and units and units[-1][0] in _MFT_CONTEXT:
            units[-1].append(name)
        elif name == "shellhistory" and "cron" in detectors:
            units.append([name, "cron"])
        else:
            units.append([name])
    return units
