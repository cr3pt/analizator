"""One filesystem walk and bounded, ordered digest work across isolated processes."""
import json
import os
from collections.abc import Callable
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass
from queue import Empty, Full, Queue
from threading import Semaphore
from typing import Any

from analizator.contracts.types import Artifact, FileEntry
from analizator.known import digests_from
from analizator.scan_resources import available_memory
from analizator.worker.digest_batch import CONTROL_FILE, MAX_BATCH_BYTES, pack
from analizator.worker.open_progress import OpenProgress, current_progress

MIN_VOLUME = 1 << 30
MIN_LANE_MEMORY = 768 << 20
BATCH_ENTRIES = 48
BATCH_DATA = 8 << 20
HOST_RESERVE = 32 << 20
LANE_RESERVE = 16 << 20
MAX_WARNINGS = 1000
MAX_BATCH_RESULTS = 4 << 20


@dataclass(frozen=True)
class Plan:
    workers: int
    lane_bytes: int


def choose(size: int, cpus: int, available: int, worker_limit: int, *,
           minimum_lane: int = MIN_LANE_MEMORY, scratch_per_lane: int = 0,
           min_workers: int = 4) -> Plan | None:
    if size < MIN_VOLUME or worker_limit < minimum_lane:
        return None
    budget = max(0, available) * 4 // 5 - HOST_RESERVE
    reserve = LANE_RESERVE + scratch_per_lane
    workers = min(max(1, cpus - 1), max(0, budget) // (minimum_lane + reserve))
    # On a single volume two workers did not improve throughput in the native comparison.
    if workers < max(2, min_workers):
        return None
    return Plan(workers, min(worker_limit, budget // workers - reserve))


def plan(size: int, worker_limit: int, *, minimum_lane: int = MIN_LANE_MEMORY,
         scratch_per_lane: int = 0, min_workers: int = 4) -> Plan | None:
    try:
        return choose(size, os.process_cpu_count() or 1, available_memory(), worker_limit,
                      minimum_lane=minimum_lane, scratch_per_lane=scratch_per_lane, min_workers=min_workers)
    except (ImportError, OSError):
        return None


def together(size: int, cpus: int, available: int, worker_limit: int, clam_limit: int,
             structural: int = 0, engines: tuple[str, ...] = ("clamav", "yara")) -> dict[str, Plan]:
    """Partition one CPU and memory budget; an engine pool includes its filesystem reader."""
    if size < MIN_VOLUME or worker_limit < MIN_LANE_MEMORY:
        return {}
    budget = max(0, available) * 4 // 5 - HOST_RESERVE
    cores = max(1, cpus - 1)
    reservations = {"clamav": (clam_limit, clam_limit, LANE_RESERVE + (1 << 30), cores),
                    "yara": (MIN_LANE_MEMORY, worker_limit, LANE_RESERVE, cores)}
    reservations = {name: params for name, params in reservations.items() if name in engines}
    if structural:
        reservations["groups"] = (MIN_LANE_MEMORY, worker_limit, LANE_RESERVE + (64 << 20), structural)
    if len(reservations) < 2:
        return {}
    counts = dict.fromkeys(reservations, 2)
    if any(maximum < 2 for _, _, _, maximum in reservations.values()):
        return {}
    used = sum(2 * (minimum + extra) for minimum, _, extra, _ in reservations.values())
    if used > budget or sum(counts.values()) > cores:
        return {}
    while sum(counts.values()) < cores:
        added = False
        for name, (minimum, _, extra, maximum) in reservations.items():
            if counts[name] < maximum and used + minimum + extra <= budget:
                counts[name] += 1
                used += minimum + extra
                added = True
                if sum(counts.values()) == cores:
                    break
        if not added:
            break
    share = (budget - used) // sum(counts.values())
    return {name: Plan(counts[name], min(limit, minimum + share))
            for name, (minimum, limit, _, _) in reservations.items()}


class FeedHandler:
    """The feed exposes only queued metadata through a reserved IPC file index."""

    def __init__(self, source: Any, lock: Any, get: Callable[[], bytes] | None = None) -> None:
        self.source, self.lock, self.get = source, lock, get

    def stat(self, file: int) -> int | None:
        with self.lock:
            return self.source.stat(file)  # type: ignore[no-any-return]

    def __call__(self, req: Any) -> bytes:
        if req.file != CONTROL_FILE:
            with self.lock:
                return bytes(self.source(req))
        if self.get is None or req.offset != 0 or req.length != MAX_BATCH_BYTES:
            raise ValueError("invalid digest feed request")
        return self.get()


def run_ordered(
    *,
    workers: int,
    max_size: int | None,
    walk: Callable[[Callable[[FileEntry], None]], list[str]],
    digest: Callable[[Callable[[], bytes], Callable[[Artifact], None]], list[str]],
    sink: Callable[[Artifact], None],
    progress: Callable[[dict[str, Any]], None] | None = None,
    module: str = "detect.hashlist",
    step: str = "hashes",
    preview: Callable[[Artifact], Artifact | None] | None = None,
) -> list[str]:
    """Only the calling thread emits results. Nothing is counted before reading."""
    if workers < 2:
        raise ValueError("a parallel digest plan requires at least two workers")
    control = OpenProgress(parent=current_progress())
    ready: Queue[tuple[int, list[FileEntry]]] = Queue(maxsize=workers)
    results: Queue[tuple[int, int, list[Artifact]]] = Queue()
    slots = Semaphore(2 * workers)
    warnings: list[str] = []
    notices = 0

    def tracked(fn: Callable[[], Any]) -> Any:
        with control.track():
            return fn()

    def produce() -> tuple[list[str], int]:
        batch: list[FileEntry] = []
        size = wire = seq = 0
        skipped: list[str] = []

        def send() -> None:
            nonlocal size, wire, seq
            if not batch:
                return
            while not control.cancelled():
                if slots.acquire(timeout=0.1):
                    break
            else:
                raise RuntimeError("digest walk cancelled")
            while not control.cancelled():
                try:
                    ready.put((seq, batch.copy()), timeout=0.1)
                    break
                except Full:
                    continue
            else:
                raise RuntimeError("digest walk cancelled")
            seq += 1
            batch.clear()
            size = wire = 0

        def take(e: FileEntry) -> None:
            nonlocal size, wire
            if control.cancelled():
                raise RuntimeError("digest walk cancelled")
            if e.kind != "file" or (max_size is not None and (not e.allocated or not e.size)):
                return
            if max_size is not None and e.size > max_size:
                if len(skipped) < MAX_WARNINGS:
                    skipped.append(f"{e.path}: skipped, size {e.size} exceeds {max_size}")
                elif len(skipped) == MAX_WARNINGS:
                    skipped.append("further oversized files skipped")
                return
            estimated = 12 * len(e.path) + 512
            if batch and (size + e.size > BATCH_DATA or wire + estimated > MAX_BATCH_BYTES):
                send()
            batch.append(e)
            size += e.size
            wire += estimated
            if len(batch) >= BATCH_ENTRIES:
                send()

        errors = walk(take)
        send()
        return [*errors, *skipped], seq

    def consume(producer: Future[Any]) -> list[str]:
        seq = -1
        entries: list[FileEntry] = []
        got: list[Artifact] = []
        index = 0
        missing = 0
        result_bytes = 0
        paths: set[str] = set()

        def finish() -> None:
            nonlocal missing
            if seq < 0:
                return
            if max_size is not None:
                missing += len(entries) - len(got)
            results.put((seq, len(entries), got.copy()))
            got.clear()

        def request() -> bytes:
            nonlocal seq, entries, index, result_bytes, paths
            finish()
            seq, entries, index, result_bytes = -1, [], 0, 0
            paths = set()
            while not control.cancelled():
                try:
                    seq, entries = ready.get(timeout=0.05)
                    paths = {e.path for e in entries}
                    return pack(entries, max_size)
                except Empty:
                    if producer.done() and ready.empty():
                        producer.result()
                        return b""
            return b""

        def accept(a: Artifact) -> None:
            nonlocal index, result_bytes
            if seq < 0 or a.module != module or a.source_path not in paths:
                raise ValueError("result outside its assigned scan batch")
            if max_size is None:
                from analizator.fsbackend import ScanResourceFailure

                result_bytes += len(json.dumps(a.data, ensure_ascii=True)) + len(a.source_path) * 4 + 1024
                if result_bytes > MAX_BATCH_RESULTS:
                    raise ScanResourceFailure("parallel detector produced too many results in a single batch")
                if preview is not None:
                    a = preview(a) or a
                got.append(a)
                return
            d = digests_from(a)
            if d is None:
                raise ValueError("invalid parallel digest record")
            while index < len(entries):
                e = entries[index]
                index += 1
                if (e.path, e.size, e.mtime_ns) == (a.source_path, d.size, a.timestamp_ns):
                    got.append(a)
                    return
            raise ValueError("digest outside its assigned batch")

        errors = digest(request, accept)
        if seq >= 0:
            raise ValueError("digest worker stopped before acknowledging its final batch")
        if missing:
            if not errors:
                raise ValueError("digest worker silently omitted files")
            errors = [*errors, f"{missing} assigned files could not be hashed"]
        return errors

    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="disk-digest") as pool:
        producer = pool.submit(tracked, produce)
        active = {pool.submit(tracked, lambda: consume(producer)) for _ in range(workers - 1)}
        expected: int | None = None
        ordered: dict[int, tuple[int, list[Artifact]]] = {}
        next_seq = seen = size = 0
        try:
            if progress is not None:
                progress({"phase": "plan", "steps": [step], "files": 0, "bytes": 0, "seconds": 0})
                progress({"phase": "step", "step": 0, "files": 0, "bytes": 0})
            while active or expected is None or next_seq < expected:
                if control.cancelled():
                    raise RuntimeError("digest pool cancelled")
                if expected is None and producer.done():
                    errors, expected = producer.result()
                    warnings.extend(errors[:MAX_WARNINGS])
                    if not ready.empty():
                        active.add(pool.submit(tracked, lambda: consume(producer)))
                done, active = wait(active, timeout=0, return_when=FIRST_COMPLETED)
                for future in done:
                    errors = future.result()
                    notices += len(errors)
                    warnings.extend(errors[:max(0, MAX_WARNINGS - len(warnings))])
                try:
                    seq, count, got = results.get(timeout=0.05)
                except Empty:
                    if not active and expected is not None and next_seq < expected:
                        raise ValueError("parallel digest workers did not complete all batches") from None
                    continue
                if seq < next_seq or seq in ordered or (expected is not None and seq >= expected):
                    raise ValueError("unexpected parallel digest batch")
                ordered[seq] = (count, got)
                while next_seq in ordered:
                    count, got = ordered.pop(next_seq)
                    for a in got:
                        if max_size is not None:
                            size += int(a.data["size"])
                        sink(a)
                    seen += count
                    next_seq += 1
                    slots.release()
                    if progress is not None:
                        progress({"phase": "step", "step": 0, "files": seen, "bytes": size,
                                  "served": control.snapshot()[1]})
            if next_seq != expected or ordered:
                raise ValueError("parallel digest coverage could not be confirmed")
        finally:
            control.cancel()
    if notices > MAX_WARNINGS:
        warnings.append("further digest warnings omitted")
    return warnings
