"""Measure 1/2/4 sandboxed readers on small and generated NTFS volumes in E01."""
import argparse
import gzip
import hashlib
import json
import os
import resource
import subprocess
import tempfile
import threading
import time
from collections import deque
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from pathlib import Path
from queue import Empty, Full, Queue

import psutil
from ewf_benchmark_fixture import VOLUME_BYTES, expected_digests

from analizator.fsbackend import FS_LIMITS, TASK
from analizator.imageio.ewf_writer import EwfWriter
from analizator.known import digests_from
from analizator.scan_resources import available_memory
from analizator.worker.digest_batch import BATCH_FILE, CONTROL_FILE, MAX_BATCH_BYTES, pack
from analizator.worker.evidence import FileSetHandler
from analizator.worker.supervisor import run_worker

ROOT = Path(__file__).resolve().parents[1]
WINDOWS = 8
NTFS_SIZE = 8 << 20
CACHE_BYTES = 16 << 20
MAX_FILE = 4 << 20
SMALL_FILE_SHA = "4355a46b19d348dc2f57c046f8ef63d4538ebb936000f3c9ee954a27460dd865"
COUNTS = (1, 2, 4)
ORDERS = (COUNTS, COUNTS[::-1], (2, 4, 1))


@dataclass(frozen=True)
class Workload:
    size: int
    windows: int
    expected: dict[str, str]
    min_files: int

    @property
    def expected_skip(self) -> str:
        # Both fixtures use 4096-byte NTFS clusters. $BadClus:$Bad spans the volume,
        # not a file payload; it is deliberately excluded by the file size limit.
        return f"/$BadClus:$Bad: skipped, size {self.size - 4096} exceeds {MAX_FILE}"



class ReadMeter:
    def __init__(self, shared, next_batch=None):
        self.shared = shared
        self.next_batch = next_batch
        self.requests = self.bytes_served = 0

    def stat(self, index):
        return self.shared.stat(index)

    def __call__(self, req):
        if self.next_batch is not None and req.file == CONTROL_FILE:
            if req.offset != 0 or req.length != MAX_BATCH_BYTES:
                raise ValueError("unexpected digest feed request")
            return self.next_batch()
        data = self.shared(req)
        self.requests += 1
        self.bytes_served += len(data)
        return data


def fixture(directory, raw_path=None):
    if raw_path is None:
        fixture_path = ROOT / "tests/data/ntfs_idx.raw.gz"
        with fixture_path.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != (
                    "d4e53f6fe130b3402fbbc2953c15ce06267055075dfcb44bad70b6ee3929f3b0"):
                raise ValueError("unexpected bundled NTFS fixture checksum")
        with gzip.open(fixture_path, "rb") as stream:
            media = stream.read(NTFS_SIZE + 1)
        if len(media) != NTFS_SIZE:
            raise ValueError("unexpected bundled NTFS fixture size")
        workload = Workload(NTFS_SIZE, WINDOWS, {"/d/f1": SMALL_FILE_SHA}, 47)
        chunks = (media for _ in range(WINDOWS))
    else:
        if raw_path.stat().st_size != VOLUME_BYTES:
            raise ValueError("unexpected generated NTFS fixture size")
        expected = expected_digests()
        workload = Workload(VOLUME_BYTES, 1, expected, len(expected))

        def raw_chunks() -> Iterable[bytes]:
            with raw_path.open("rb") as stream:
                while data := stream.read(1 << 20):
                    yield data

        chunks = raw_chunks()

    path = directory / "synthetic.E01"
    writer = EwfWriter(str(path), workload.windows * workload.size, segment_size=8 << 20)
    md5 = hashlib.md5(usedforsecurity=False)
    sha1 = hashlib.sha1(usedforsecurity=False)
    for data in chunks:
        writer.write(data)
        md5.update(data)
        sha1.update(data)
    writer.finish(md5.hexdigest(), sha1.hexdigest())
    return path, workload


def cpu_seconds():
    children = resource.getrusage(resource.RUSAGE_CHILDREN)
    this = resource.getrusage(resource.RUSAGE_SELF)
    return children.ru_utime + children.ru_stime + this.ru_utime + this.ru_stime


def compare(path, workload, lanes, *, single=False, persistent=False):
    limit = min(FS_LIMITS.memory_bytes, available_memory() * 4 // 5 // lanes)
    if limit < 256 << 20:
        raise RuntimeError("Not enough available RAM for the benchmark's worker budgets")
    limits = replace(FS_LIMITS, memory_bytes=limit, wall_seconds=90.0, cpu_seconds=90)
    source = FileSetHandler("e01", str(path))
    peak = 0
    process = psutil.Process()
    stop = threading.Event()

    def sample_memory():
        nonlocal peak
        while not stop.is_set():
            rss = process.memory_info().rss
            for child in process.children():
                try:
                    rss += child.memory_info().rss
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
            peak = max(peak, rss)
            stop.wait(0.01)

    first = []
    first_lock = threading.Lock()
    start = time.perf_counter()
    before = cpu_seconds()

    def job(index, entries=None, get_batch=None):
        records = {}
        assigned = []

        def payload():
            next_entries = get_batch()
            if next_entries is None:
                return b""
            assigned.extend(next_entries)
            return pack(next_entries, MAX_FILE)

        meter = ReadMeter(source, payload if get_batch is not None else None)

        def take(a):
            if a.module != "detect.hashlist":
                return
            d = digests_from(a)
            if d is None or a.source_path in records:
                raise ValueError("bad or repeated digest from worker")
            records[a.source_path] = (d.size, d.md5, d.sha1, d.sha256)
            with first_lock:
                if not first:
                    first.append(time.perf_counter() - start)

        params = {"op": "digests", "container": "e01", "size": workload.size,
                  "window": [index * workload.size, workload.size], "count_first": False, "max_size": MAX_FILE,
                  "ewf_cache_bytes": CACHE_BYTES}
        files = None
        if entries is not None:
            params["digest_batch"] = True
            files = {BATCH_FILE: pack(entries, MAX_FILE)}
        if get_batch is not None:
            params["digest_feed"] = True
        result = run_worker(TASK, limits, meter, sandbox=True, on_artifact=take, params=params, files=files)
        targets = assigned if get_batch is not None else entries
        skips = (workload.expected_skip,) if targets is None else ()
        if targets is not None and records.keys() != {e.path for e in targets}:
            raise RuntimeError("actual digest paths do not match the assigned paths")
        if result.status != "ok" or tuple(result.errors) != skips or len(records) < (
                workload.min_files if targets is None else len(targets)):
            raise RuntimeError(f"window {index}: {result.status}, {result.detail}, {result.errors[:3]}")
        return records, meter.requests, meter.bytes_served

    def pipeline(pool):
        ready = Queue(maxsize=lanes)
        pending = deque()
        stopped = threading.Event()
        results = []
        meter = ReadMeter(source)

        def publish(entries):
            while not stopped.is_set():
                try:
                    ready.put(entries, timeout=0.1)
                    return
                except Full:
                    continue
            raise RuntimeError("digest batch consumer stopped")

        def walk():
            batch = []
            batch_size = 0

            def take(entry):
                nonlocal batch_size
                if entry.kind != "file" or not entry.allocated or not 0 < entry.size <= MAX_FILE:
                    return
                if batch and batch_size + entry.size > 8 << 20:
                    publish(batch.copy())
                    batch.clear()
                    batch_size = 0
                batch.append(entry)
                batch_size += entry.size
                if len(batch) == (12 if workload.windows > 1 else 48):
                    publish(batch.copy())
                    batch.clear()
                    batch_size = 0

            result = run_worker(TASK, limits, meter, sandbox=True, on_entry=take,
                                params={"op": "walk", "container": "e01", "size": workload.size,
                                        "window": [0, workload.size]})
            if result.status != "ok" or result.errors:
                raise RuntimeError(f"walker: {result.status}, {result.detail}, {result.errors[:3]}")
            if batch:
                publish(batch)

        producer = pool.submit(walk)

        def get_batch():
            while not stopped.is_set():
                try:
                    return ready.get(timeout=0.05)
                except Empty:
                    if producer.done() and ready.empty():
                        producer.result()
                        return None
            return None

        try:
            if persistent:
                pending.extend(pool.submit(job, 0, None, get_batch) for _ in range(lanes - 1))
                while not producer.done():
                    # Surface a failed consumer even if it leaves the producer blocked
                    # on a full queue. The finally block wakes the producer.
                    for future in pending:
                        if future.done():
                            future.result()
                    time.sleep(0.01)
                producer.result()
                if not ready.empty():
                    pending.append(pool.submit(job, 0, None, get_batch))
            else:
                while (entries := get_batch()) is not None:
                    pending.append(pool.submit(job, 0, entries))
                    if len(pending) >= lanes:
                        results.append(pending.popleft().result())
            results.extend(future.result() for future in pending)
            producer.result()
        finally:
            stopped.set()
        merged = {}
        reads, size = meter.requests, meter.bytes_served
        for records, n, b in results:
            if merged.keys() & records.keys():
                raise RuntimeError("digest batches overlap")
            merged.update(records)
            reads += n
            size += b
        return [(merged, reads, size)]

    sampler = threading.Thread(target=sample_memory, daemon=True)
    sampler.start()
    try:
        with ThreadPoolExecutor(max_workers=lanes) as pool:
            if single:
                windows = pipeline(pool) if lanes > 1 else [job(0)]
            else:
                windows = list(pool.map(job, range(workload.windows)))
    finally:
        stop.set()
        sampler.join()
        source.close()
    wall = time.perf_counter() - start
    cpu = cpu_seconds() - before
    datasets, reads, sizes = zip(*windows, strict=True)
    known = datasets[0]
    if len(known) < workload.min_files or any(rows != known for rows in datasets):
        raise RuntimeError("NTFS digest coverage differs between windows")
    if any(known.get(path, (None, None, None, None))[3] != expected for path, expected in workload.expected.items()):
        raise RuntimeError("Benchmark digest differs from the fixture reference")
    scenario = "single-volume-feed" if persistent else "single-volume-batches" if single else "distinct-windows"
    results = {"scenario": scenario, "window_bytes": workload.size,
               "lanes": lanes, "seconds": round(wall, 4), "first_digest_s": round(first[0], 4),
               "files": len(windows) * len(known), "logical_bytes": len(windows) * sum(x[0] for x in known.values()),
               "ipc_reads": sum(reads), "ipc_bytes": sum(sizes), "cpu_s": round(cpu, 4),
               "peak_combined_rss": peak, "worker_memory_limit": limit}
    return results, known


def verify_cli(raw, e01, workload, directory):
    """Exercise the actual preliminary CLI and case store on RAW and E01 under Seatbelt."""
    import io
    from contextlib import closing, redirect_stderr, redirect_stdout
    from unittest.mock import patch

    from analizator import commands_fs, known
    from analizator.cli import main as cli
    from analizator.detect.hashlist import HashDB
    from analizator.parallel_digests import Plan

    db = directory / "fixture.db"
    with closing(HashDB(str(db))) as hashes:
        hashes.import_lines("synthetic-nsrl", "good", list(workload.expected.values())[:12])
        hashes.import_lines("synthetic-ioc", "bad", list(workload.expected.values())[-2:])
    args = ["scan", "--hashdb", str(db), "--preliminary", "--progress", "--json"]
    limit = min(FS_LIMITS.memory_bytes, available_memory() * 4 // 5 // 4 - (16 << 20))
    if limit < 256 << 20:
        raise RuntimeError("Not enough available RAM for the CLI comparison")
    for path in (raw, e01):
        prior = None
        for parallel in (False, True):
            output, trace = io.StringIO(), io.StringIO()
            # CI has 3 virtual cores; force the same experimental four-worker
            # plan and admit the small synthetic volume for this comparison only.
            with (patch("analizator.parallel_digests.MIN_VOLUME", 1),
                  patch("analizator.parallel_digests.plan", return_value=Plan(4, limit) if parallel else None),
                  patch.object(commands_fs, "SCAN_DETECTORS", [("detect.signature", "signatures")]),
                  patch.object(known, "MAX_SIZE", MAX_FILE), redirect_stdout(output), redirect_stderr(trace)):
                case = directory / f"{path.suffix[1:]}-{int(parallel)}.noindex"
                code = cli([*args, str(path), "--case", str(case)])
            if code:
                raise RuntimeError(f"preliminary CLI failed ({code}): {trace.getvalue()[-2000:]}")
            written = json.loads(output.getvalue())
            if written["known_files"] != 12 or written["artifacts"]["hashes"] != 2:
                raise RuntimeError("preliminary classification differs from the independent fixture hashes")
            if ("hashes completed with 4 workers" in trace.getvalue()) != parallel:
                raise RuntimeError("preliminary CLI did not use the expected worker mode")
            if prior is not None and prior != written:
                raise RuntimeError("parallel preliminary CLI changed scan results")
            prior = written
        print(f"Native preliminary CLI: same serial/parallel results ({path.suffix})", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--large-ntfs", type=Path, help="synthetic fixture produced by ewf_benchmark_fixture.py")
    args = parser.parse_args()
    cpus = os.process_cpu_count() or 1
    print(json.dumps({"available_cpus": cpus, "recommended_max": max(1, cpus - 1),
                      "host": subprocess.check_output(["uname", "-smr"], text=True).strip()}), flush=True)
    with tempfile.TemporaryDirectory(suffix=".noindex") as work:
        path, workload = fixture(Path(work), args.large_ntfs)
        # Run in alternating order; this is a warm-cache throughput comparison, not
        # a physical-disk benchmark. Hash/read every window in each iteration.
        warmup, reference = compare(path, workload, 1, single=args.large_ntfs is not None)
        print(json.dumps({"warmup": warmup}), flush=True)
        if args.large_ntfs is None:
            for iteration, order in enumerate(ORDERS, 1):
                for lanes in order:
                    row, actual = compare(path, workload, lanes)
                    if actual != reference:
                        raise RuntimeError("digest results changed when varying worker count")
                    print(json.dumps({"iteration": iteration, **row}), flush=True)
        for iteration, order in enumerate(ORDERS, 1):
            for lanes in order:
                if args.large_ntfs is None or lanes == 1:
                    row, actual = compare(path, workload, lanes, single=True)
                    if actual != reference:
                        raise RuntimeError("a batch changed coverage on the single NTFS volume")
                    print(json.dumps({"iteration": iteration, **row}), flush=True)
                if lanes > 1:
                    row, actual = compare(path, workload, lanes, single=True, persistent=True)
                    if actual != reference:
                        raise RuntimeError("a persistent worker changed coverage")
                    print(json.dumps({"iteration": iteration, **row}), flush=True)
        if args.large_ntfs is not None:
            verify_cli(args.large_ntfs, path, workload, Path(work))


if __name__ == "__main__":
    main()
