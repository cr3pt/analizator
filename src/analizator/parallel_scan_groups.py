"""Consume independent isolated detector groups in stable checkpoint order."""
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from queue import Empty, Full, Queue
from typing import Any

from analizator.contracts.types import Artifact
from analizator.worker.open_progress import OpenProgress

ArtifactSink = Callable[[Artifact], None]
ProgressSink = Callable[[dict[str, Any]], None]
Group = Callable[[ArtifactSink, ProgressSink], list[str]]
QUEUE_LIMIT = 4


def run(groups: Sequence[Group], sink: ArtifactSink, begin: Callable[[], ProgressSink],
        on_result: Callable[[list[str]], None]) -> None:
    """Finish output in scan order; cancel siblings on error; leave case writes with the caller."""
    if len(groups) < 2:
        raise ValueError("parallel scan requires at least two groups")
    control = OpenProgress()
    channels = [Queue[tuple[str, Any]](maxsize=QUEUE_LIMIT) for _ in groups]

    def produce(task: Group, channel: Queue[tuple[str, Any]]) -> None:
        def emit(kind: str, data: Any) -> None:
            while not control.cancelled():
                try:
                    channel.put((kind, data), timeout=0.1)
                    return
                except Full:
                    continue
            raise RuntimeError("detector group cancelled")

        with control.track():
            warnings = task(lambda a: emit("artifact", a), lambda p: emit("progress", p))
        emit("finished", warnings)

    with ThreadPoolExecutor(max_workers=len(groups), thread_name_prefix="disk-detector") as pool:
        futures = [pool.submit(produce, task, channel) for task, channel in zip(groups, channels, strict=True)]
        try:
            for channel, future in zip(channels, futures, strict=True):
                progress = begin()
                while True:
                    try:
                        kind, payload = channel.get(timeout=0.05)
                    except Empty:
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
