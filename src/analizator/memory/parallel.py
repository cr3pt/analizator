"""Ordered parallel memory scanning. Only the coordinator writes to the case."""
import os
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from queue import Empty, Full, Queue
from threading import Event
from typing import Any

from analizator.contracts.types import Artifact
from analizator.memory.run import META_MODULE, MemoryDumpError, run_memory
from analizator.scan_resume import Checkpoint

MIN_WORKER = 384 << 20
BLOCK = 16 << 20


@dataclass(frozen=True)
class Plan:
    threads: int
    budget: int

    def share(self, lane: int) -> int:
        amount, extra = divmod(self.budget, self.threads)
        return amount + int(lane < extra)


def resources(size: int, available: int, cpus: int) -> Plan:
    budget = available * 4 // 5
    if budget <= 0:
        raise MemoryDumpError("no available memory for scanning")
    # Avoid idle interpreters for small dumps and pathological overcommit on high-core hosts.
    lanes = max(1, min(cpus - 1, (size + BLOCK - 1) // BLOCK, budget // MIN_WORKER))
    return Plan(lanes, budget)


def plan_scan(size: int) -> Plan:
    try:
        import psutil
    except ImportError as exc:
        raise MemoryDumpError("memory scanning requires psutil. Update the analizator installation.") from exc

    available = int(psutil.virtual_memory().available)
    group = Path("/sys/fs/cgroup")
    try:
        cap = int((group / "memory.max").read_text())
        used = int((group / "memory.current").read_text())
        available = min(available, max(0, cap - used))
    except (OSError, ValueError):
        pass
    cpus = getattr(os, "process_cpu_count", os.cpu_count)() or 1
    return resources(size, available, cpus)


class _Stopped(Exception):
    pass


@contextmanager
def _workers(path: str, params: dict[str, Any], sandbox: bool, rules: bytes | None,
             plan: Plan, start: int) -> Iterator[list[Queue[Any]]]:
    # Streams have independent backpressure. A slow earlier chunk must not strand its producer
    # behind a later one in a shared queue. Only a handful of IPC records are held per lane.
    queues = [Queue[Any](maxsize=4) for _ in range(plan.threads)]
    stop = Event()

    def produce(lane: int) -> None:
        def send(value: Any) -> None:
            while not stop.is_set():
                try:
                    queues[lane].put(value, timeout=0.1)
                    return
                except Full:
                    continue
            raise _Stopped

        try:
            _, errors = run_memory(path, {**params, "stripe": [lane, plan.threads, start]},
                                   send, None, sandbox, rules, events=send, memory_bytes=plan.share(lane))
            if errors:
                raise MemoryDumpError(errors[-1])
            send(None)
        except _Stopped:
            return
        except BaseException as exc:
            if not stop.is_set():
                send(exc)

    with ThreadPoolExecutor(max_workers=plan.threads, thread_name_prefix="memory") as pool:
        try:
            for i in range(plan.threads):
                pool.submit(produce, i)
            yield queues
        finally:
            stop.set()


def _get(q: Queue[Any]) -> Artifact | None:
    while True:
        try:
            value = q.get(timeout=0.25)
            break
        except Empty:
            continue  # Keep Ctrl+C interruptible on Windows.
    if isinstance(value, BaseException):
        raise value
    return value


def scan_parallel(path: str, params: dict[str, Any], sink: Callable[[Artifact], None],
                  progress: Callable[[int, int], None], sandbox: bool, rules: bytes | None, *,
                  job: Checkpoint, counts: dict[str, int], plan: Plan) -> tuple[dict[str, Any], list[str]]:
    from analizator.worker.tasks.memory import PROGRESS_EVERY, SAVE_SECONDS

    state = job.state
    done = mark = state.get("done", 0)
    hits, dropped = state.get("hits", 0), state.get("dropped", 0)
    seen = set(state.get("seen", []))
    saved = time.monotonic()
    totals = job.totals()
    with _workers(path, params, sandbox, rules, plan, done) as queues:
        info: dict[str, Any] = {}
        for q in queues:
            first = _get(q)
            if first is None or first.module != META_MODULE or first.kind != "memory_info":
                raise MemoryDumpError("missing worker dump header")
            if info and info != first.data:
                raise MemoryDumpError("memory workers disagree on dump layout")
            info = dict(first.data)
        total = info["mapped_bytes"]
        lane = 0
        while done < total:
            art = _get(queues[lane])
            if art is None:
                raise MemoryDumpError("incomplete memory stripe")
            if art.module != META_MODULE:
                if art.kind == "kernel_banner":
                    banner = art.data.get("banner")
                    if not isinstance(banner, str) or not banner.isascii():
                        raise MemoryDumpError("invalid banner")
                    if banner in seen or len(seen) >= 64:
                        continue
                    seen.add(banner)
                if art.kind in ("memory_hit", "yara_match"):
                    if hits >= params["max_hits"]:
                        return info, [f"memory scan: limit of {hits} hits reached"]
                    hits += 1
                sink(art)
                continue
            if art.kind == "batch":
                for key, n, phys in job.checked_rows(art.data.get("rows")):
                    if key not in totals and len(totals) >= 100_000:
                        dropped += n
                        continue
                    previous, first_phys = totals.get(key, (0, phys))
                    if previous + n >= 2**63:
                        raise MemoryDumpError("invalid aggregate count")
                    totals[key] = job.changes[key] = (previous + n, first_phys)
                continue
            end = art.data.get("done")
            if (art.kind != "chunk_end" or type(end) is not int or art.data.get("start") != done
                    or not done < end <= min(total, done + BLOCK)):
                raise MemoryDumpError("out-of-order memory chunk")
            done = end
            lane = (lane + 1) % plan.threads
            now = time.monotonic()
            if done == total or done - mark >= PROGRESS_EVERY or now - saved >= SAVE_SECONDS:
                job.publish({"done": done, "hits": hits, "seen": sorted(seen), "dropped": dropped, "counts": counts})
                progress(done, total)
                mark, saved = done, now
        for q in queues:
            if _get(q) is not None:
                raise MemoryDumpError("extra memory data")
    for (kind, value), (count, phys) in totals.items():
        sink(Artifact("memory", "memory_" + kind, path, None,
                      {"severity": "info", "value": value[:512], "count": count, "phys": int(phys)}))
    return info, ([f"memory scan: {dropped} more unique URLs/e-mails/endpoints not kept"] if dropped else [])
