"""One filesystem walk and bounded, ordered digest work across isolated processes."""
import json
import os
import time
from collections import OrderedDict
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from queue import Empty, Full, Queue, SimpleQueue
from threading import Lock, Semaphore
from typing import Any

from analizator.contracts.types import Artifact, FileEntry
from analizator.known import digests_from
from analizator.scan_catalog import MAX_CATALOG
from analizator.scan_resources import available_memory
from analizator.worker.digest_batch import CONTROL_FILE, MAX_BATCH_BYTES, pack
from analizator.worker.open_progress import OpenProgress, current_progress

MIN_VOLUME = 1 << 30
MIN_LANE_MEMORY = 768 << 20
BATCH_ENTRIES = 48
BATCH_DATA = 8 << 20
HOST_RESERVE = (32 << 20) + MAX_CATALOG
LANE_RESERVE = 16 << 20
STRUCTURAL_RESERVE = 64 << 20
MAX_WARNINGS = 1000
MAX_BATCH_RESULTS = 4 << 20

STREAM_QUEUE = 4
SINGLE_FILE_BATCHES = frozenset({
    "windows.evtx", "macos.tcc", "macos.knowledgec", "macos.dsstore", "macos.profiles", "macos.btm", "macos.biome",
})
BatchResult = tuple[int, int, list[Artifact], list[Any] | None, dict[str, Any] | None]
BatchStream = Queue[Artifact | BatchResult]


@dataclass(frozen=True)
class Plan:
    workers: int
    lane_bytes: int


def cpu_budget(cpus: int) -> int:
    """Leave at least 20% of logical CPUs (and one CPU where possible) to the host."""
    return max(1, min(cpus * 4 // 5, cpus - 1))


def choose(size: int, cpus: int, available: int, worker_limit: int, *,
           minimum_lane: int = MIN_LANE_MEMORY, scratch_per_lane: int = 0,
           min_workers: int = 4) -> Plan | None:
    if size < MIN_VOLUME or worker_limit < minimum_lane:
        return None
    budget = max(0, available) * 4 // 5 - HOST_RESERVE
    reserve = LANE_RESERVE + scratch_per_lane
    workers = min(cpu_budget(cpus), max(0, budget) // (minimum_lane + reserve))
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
    if "signatures" in engines:
        return {}  # always planned separately, never alongside another detector
    cores = cpu_budget(cpus)
    reservations = {"clamav": (clam_limit, clam_limit, LANE_RESERVE + (1 << 30), cores),
                    "yara": (MIN_LANE_MEMORY, worker_limit, LANE_RESERVE, cores)}
    reservations = {name: params for name, params in reservations.items() if name in engines}
    if structural:
        reservations["groups"] = (MIN_LANE_MEMORY, worker_limit, LANE_RESERVE + STRUCTURAL_RESERVE, structural)
    if len(reservations) < 2:
        return {}
    counts = dict.fromkeys(reservations, 2)
    if any(maximum < 2 for _, _, _, maximum in reservations.values()):
        return {}
    used = sum(counts[name] * (minimum + extra) for name, (minimum, _, extra, _) in reservations.items())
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


class ReadCache:
    """One immutable image window, one live classification, no IPC control data."""

    def __init__(self, budget: int) -> None:
        self.budget = budget
        self.lock = Lock()
        self.blocks: OrderedDict[tuple[int, int, int], bytes] = OrderedDict()
        self.used = self.hits = self.reused = 0

    def read(self, source: Any, req: Any) -> bytes:
        # Only exact, previously authorized reads. Never widen a worker request
        # or cache short reads/errors. Different segments have separate keys.
        key = req.file, req.offset, req.length
        charge = req.length + 384
        if not req.length or charge > self.budget:
            return bytes(source(req))
        with self.lock:
            data = self.blocks.get(key)
            if data is not None:
                self.blocks.move_to_end(key)
                self.hits += 1
                self.reused += len(data)
                return data
        # Preserve parallel pread. Simultaneous misses may independently read.
        data = bytes(source(req))
        if len(data) == req.length:
            with self.lock:
                if key not in self.blocks:
                    while self.used + charge > self.budget:
                        _, old = self.blocks.popitem(last=False)
                        self.used -= len(old) + 384
                    self.blocks[key] = data
                    self.used += charge
        return data


class FeedHandler:
    """The feed exposes only queued metadata through a reserved IPC file index."""

    def __init__(self, source: Any, lock: Any, get: Callable[[], bytes] | None = None,
                 cache: ReadCache | None = None) -> None:
        self.cache = cache
        from contextlib import nullcontext

        self.source, self.get = source, get
        self.lock = nullcontext() if getattr(source, "parallel_reads", False) is True else lock
        self.requests = self.bytes_served = 0

    def stat(self, file: int) -> int | None:
        with self.lock:
            return self.source.stat(file)  # type: ignore[no-any-return]

    def __call__(self, req: Any) -> bytes:
        if req.file != CONTROL_FILE:
            self.requests += 1
            with self.lock:
                data = self.cache.read(self.source, req) if self.cache is not None else bytes(self.source(req))
            self.bytes_served += len(data)
            return data
        if self.get is None or req.offset != 0 or req.length != MAX_BATCH_BYTES:
            raise ValueError("invalid digest feed request")
        return self.get()


def run_ordered(
    *,
    workers: int,
    max_size: int | None,
    walk: Callable[[Callable[[FileEntry], None]], list[str]],
    digest: Callable[[Callable[[], bytes], Callable[[Artifact], None]], list[str]] | None = None,
    sink: Callable[[Artifact], None],
    progress: Callable[[dict[str, Any]], None] | None = None,
    module: str = "detect.hashlist",
    step: str = "hashes",
    preview: Callable[[Artifact], Artifact | None] | None = None,
    hash_checkpoint: bool = False,
    classify: bool = False,
    dispatch: bool = False,
    hash_cursor: list[Any] | None = None,
    engine: Callable[[Callable[[], bytes], Callable[[Artifact], None], Callable[[dict[str, Any]], None]], list[str]] | None = None,
    engine_cursor: list[Any] | None = None,
    stream_results: bool = False,
    discovery: Callable[[], tuple[int, int]] | None = None,
    allowed_modules: tuple[str, ...] | None = None,
) -> list[str]:
    """Only the calling thread emits results. Nothing is counted before reading."""
    if workers < 2:
        raise ValueError("a parallel digest plan requires at least two workers")
    from analizator.worker.tasks import scan_index

    hashing = digest is not None
    if classify and not hashing:
        raise ValueError("classification needs a digest worker")
    if hash_checkpoint and (not hashing or progress is None):
        raise ValueError("hash checkpoints require digest progress")
    if (engine is None) == (digest is None) or (engine is not None and (max_size is not None or progress is None)):
        raise ValueError("invalid digest or detector worker")
    permitted_modules = frozenset((module,) if allowed_modules is None else allowed_modules)
    header_bytes = None
    if engine is not None and module == "detect.signature":
        from analizator.plugins.standard.signatures import HEADER_LEN

        # This detector reads prefixes, not whole files. Keep the actual size
        # on each entry for detector eligibility and the resume digest.
        header_bytes = HEADER_LEN
    resumable = hash_checkpoint or engine is not None
    cursor = engine_cursor if engine is not None else hash_cursor
    control = OpenProgress(parent=current_progress())
    if stream_results and engine is None:
        raise ValueError("streamed results require a file detector")
    ready: Queue[tuple[int, list[FileEntry], list[Any] | None, BatchStream | None]] = Queue(maxsize=workers)
    results: Queue[BatchResult] = Queue()
    streams: Queue[BatchStream] = Queue()  # bounded by the same unpublished-batch semaphore
    slots = Semaphore(2 * workers)
    warnings: list[str] = []
    notices = 0

    def tracked(fn: Callable[[], Any]) -> Any:
        with control.track():
            return fn()

    def produce() -> tuple[list[str], int]:
        batch: list[FileEntry] = []
        size = wire = seq = 0
        position = scan_index.FileCursor(cursor) if resumable else None
        batch_mark = None
        skipped: list[str] = []

        def send() -> None:
            nonlocal size, wire, batch_mark, seq
            if not batch:
                return
            while not control.cancelled():
                if slots.acquire(timeout=0.1):
                    break
            else:
                raise RuntimeError("digest walk cancelled")
            stream: BatchStream | None = Queue(maxsize=STREAM_QUEUE) if stream_results else None
            if stream is not None:
                streams.put(stream)
            while not control.cancelled():
                try:
                    ready.put((seq, batch.copy(), batch_mark, stream), timeout=0.1)
                    break
                except Full:
                    continue
            else:
                raise RuntimeError("digest walk cancelled")
            seq += 1
            batch.clear()
            size = wire = 0

        def take(e: FileEntry) -> None:
            nonlocal size, wire, batch_mark
            if control.cancelled():
                raise RuntimeError("digest walk cancelled")
            if e.kind != "file" or e.path == "/":
                return
            if hashing and not classify and (not e.allocated or (max_size is not None and not e.size)):
                return
            if not classify and max_size is not None and e.size > max_size:
                if len(skipped) < MAX_WARNINGS:
                    skipped.append(f"{e.path}: skipped, size {e.size} exceeds {max_size}")
                elif len(skipped) == MAX_WARNINGS:
                    skipped.append("further oversized files skipped")
                return
            if position is not None and not position.advance(e):
                return
            estimated = 12 * len(e.path) + 512
            read_cost = e.size if header_bytes is None else min(e.size, header_bytes)
            if classify and (not e.allocated or (max_size is not None and e.size > max_size)):
                read_cost = min(read_cost, 512)
            if batch and (size + read_cost > BATCH_DATA or wire + estimated > MAX_BATCH_BYTES):
                send()
            batch.append(e)
            if position is not None:
                batch_mark = position.mark()
            size += read_cost
            wire += estimated
            if len(batch) >= BATCH_ENTRIES or module in SINGLE_FILE_BATCHES:
                send()

        errors = walk(take)
        if position is not None:
            position.finish()
        send()
        return [*errors, *skipped], seq

    def consume(producer: Future[Any]) -> list[str]:
        seq = -1
        entries: list[FileEntry] = []
        got: list[Artifact] = []
        index = 0
        missing = 0
        batch_failed = False
        mark: list[Any] | None = None
        completed: dict[str, Any] | None = None
        result_bytes = 0
        paths: set[str] = set()
        stream: BatchStream | None = None

        def emit(value: Artifact | BatchResult) -> None:
            assert stream is not None
            while not control.cancelled():
                try:
                    stream.put(value, timeout=0.05)
                    return
                except Full:
                    pass
            raise RuntimeError("detector batch cancelled")

        def finish() -> None:
            nonlocal missing
            if seq < 0:
                return
            if hashing:
                missing += len(entries) - len(got)
            if engine is not None and completed is None:
                raise ValueError("worker requested more input before acknowledging its batch")
            safe = not batch_failed and (not hashing or len(entries) == len(got))
            result = seq, len(entries), got.copy(), mark if safe else None, completed
            if stream is None:
                results.put(result)
            else:
                emit(result)
            got.clear()

        def request() -> bytes:
            nonlocal seq, entries, index, result_bytes, paths, mark, completed, stream, batch_failed
            finish()
            batch_failed = False
            seq, entries, index, result_bytes = -1, [], 0, 0
            paths = set()
            completed = None
            while not control.cancelled():
                try:
                    seq, entries, mark, stream = ready.get(timeout=0.05)
                    paths = {e.path for e in entries}
                    return pack(entries, None if classify else max_size)
                except Empty:
                    if producer.done() and ready.empty():
                        producer.result()
                        return b""
            return b""

        def accept(a: Artifact) -> None:
            nonlocal index, result_bytes, batch_failed
            if seq < 0 or completed is not None or a.module not in permitted_modules or a.source_path not in paths:
                raise ValueError("result outside its assigned scan batch")
            if not hashing:
                if preview is not None:
                    a = preview(a) or a
                if stream is not None:
                    emit(a)
                    return
                from analizator.fsbackend import ScanResourceFailure

                result_bytes += len(json.dumps(a.data, ensure_ascii=True)) + len(a.source_path) * 4 + 1024
                if result_bytes > MAX_BATCH_RESULTS:
                    raise ScanResourceFailure("parallel detector produced too many results in a single batch")
                got.append(a)
                return
            if classify:
                from analizator.scan_classification import unpack

                packet = unpack(a, max_size)
                if index >= len(entries) or packet.entry != entries[index]:
                    raise ValueError("classification outside its assigned batch or out of order")
                batch_failed |= packet.hash_reason == "read" or (packet.entry.allocated and packet.prefix is None)
                index += 1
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

        def acknowledge(meta: dict[str, Any]) -> None:
            nonlocal completed
            if seq < 0 or completed is not None:
                raise ValueError("unexpected detector batch acknowledgement")
            if "yara_coverage" in meta:
                from analizator.plugins.standard.yara_scan import validate_coverage

                value = validate_coverage(meta["yara_coverage"])
                tally = ("files_scanned", "files_skipped_empty", "files_skipped_unallocated",
                         "files_skipped_size", "files_read_error", "files_engine_error")
                if sum(int(value[name]) for name in tally) != len(entries):
                    raise ValueError("parallel YARA coverage does not match the batch")
            completed = meta

        if engine is not None:
            errors = engine(request, accept, acknowledge)
        else:
            assert digest is not None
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
        active: set[Future[list[str]]] = set()
        # At most one completion per active consumer; only this thread
        # admits replacements after draining their predecessors.
        finished: SimpleQueue[Future[list[str]]] = SimpleQueue()

        def start_consumer() -> None:
            future = pool.submit(tracked, lambda: consume(producer))
            active.add(future)
            future.add_done_callback(finished.put)

        if not stream_results:
            for _ in range(workers - 1):
                start_consumer()
        expected: int | None = None
        ordered: dict[int, tuple[int, list[Artifact], list[Any] | None, dict[str, Any] | None]] = {}
        batch_warnings: dict[str, None] = {}
        coverage: dict[str, Any] | None = None
        save_after = time.monotonic() + scan_index.SAVE_INTERVAL
        next_bytes = BATCH_DATA
        next_dispatch = BATCH_ENTRIES
        can_save = resumable
        next_seq = size = 0
        seen = cursor[0] if cursor else 0
        stream_head: BatchStream | None = None
        last_discovery: tuple[int, int, bool] | None = None
        next_discovery = 0.0
        try:
            if progress is not None:
                progress({"phase": "plan", "steps": [step], "files": 0, "bytes": 0, "seconds": 0,
                          "process_slots": workers})
                progress({"phase": "step", "step": 0, "files": seen, "bytes": 0})
            while active or expected is None or next_seq < expected:
                if control.cancelled():
                    raise RuntimeError("digest pool cancelled")
                if expected is None and producer.done():
                    errors, expected = producer.result()
                    warnings.extend(errors[:MAX_WARNINGS])
                    if not stream_results and not ready.empty():
                        start_consumer()
                if discovery is not None and progress is not None:
                    now = time.monotonic()
                    walking = expected is None
                    if now >= next_discovery or (last_discovery is not None and last_discovery[2] != walking):
                        visited, candidates = discovery()
                        sample = visited, candidates, walking
                        if sample != last_discovery:
                            progress({"phase": "discovery", "name": step, "walked": visited,
                                      "candidates": candidates, "enumerating": walking})
                            last_discovery = sample
                        next_discovery = now + 1.0
                while not finished.empty():
                    future = finished.get_nowait()
                    active.remove(future)
                    errors = future.result()
                    notices += len(errors)
                    warnings.extend(errors[:max(0, MAX_WARNINGS - len(warnings))])
                if stream_results:
                    # Don't even start parser processes for a volume with no
                    # candidate files. The reader itself counts as one slot.
                    free = workers - (expected is None) - len(active)
                    for _ in range(min(free, ready.qsize())):
                        start_consumer()
                try:
                    if stream_results:
                        if stream_head is None:
                            stream_head = streams.get(timeout=0.05)
                        event = stream_head.get(timeout=0.05)
                        if isinstance(event, Artifact):
                            sink(event)
                            continue
                        stream_head = None
                        seq, count, got, mark, meta = event
                        if seq != next_seq:
                            raise ValueError("unexpected streamed detector batch")
                    else:
                        seq, count, got, mark, meta = results.get(timeout=0.05)
                except Empty:
                    if not active and expected is not None and next_seq < expected:
                        raise ValueError("parallel digest workers did not complete all batches") from None
                    continue
                if seq < next_seq or seq in ordered or (expected is not None and seq >= expected):
                    raise ValueError("unexpected parallel digest batch")
                ordered[seq] = (count, got, mark, meta)
                while next_seq in ordered:
                    count, got, mark, meta = ordered.pop(next_seq)
                    for a in got:
                        if classify:
                            d = a.data.get("digest")
                            prefix = a.data.get("prefix")
                            if isinstance(d, dict):
                                size += int(d["size"])
                            elif isinstance(prefix, str):
                                size += len(prefix) // 2
                        elif hashing:
                            size += int(a.data["size"])
                        sink(a)
                    seen += count
                    next_seq += 1
                    slots.release()
                    if progress is not None:
                        progress({"phase": "step", "step": 0, "files": seen, "bytes": size,
                                  "served": control.snapshot()[1]})
                        can_save = can_save and mark is not None
                        if can_save and meta is not None:
                            batch_warnings.update(dict.fromkeys(meta["warnings"]))
                            can_save = not meta["overflow"] and len(batch_warnings) <= 100
                            if "yara_coverage" in meta:
                                from analizator.plugins.standard.yara_scan import Coverage

                                value = meta["yara_coverage"]
                                if coverage is None:
                                    coverage = Coverage().summary()
                                for field in Coverage.__dataclass_fields__:
                                    coverage[field] = int(coverage[field]) + int(value[field])
                        if can_save and (time.monotonic() >= save_after or
                                         (dispatch and (seen >= next_dispatch or size >= next_bytes))):
                            next_bytes = size + (64 << 20)
                            next_dispatch = seen + 1024
                            if engine is None:
                                progress({"phase": "hash_cursor", "cursor": mark})
                            else:
                                progress({"phase": "file_cursor", "name": step, "cursor": mark,
                                          "warnings": list(batch_warnings),
                                          **({"yara_coverage": dict(coverage)} if coverage is not None else {})})
                            save_after = time.monotonic() + scan_index.SAVE_INTERVAL
            if next_seq != expected or ordered:
                raise ValueError("parallel digest coverage could not be confirmed")
        finally:
            control.cancel()
    if notices > MAX_WARNINGS:
        warnings.append("further digest warnings omitted")
    return warnings
