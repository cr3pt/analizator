"""Measure 1/2/4 sandboxed readers on one synthetic E01; no user-supplied input."""
import gzip
import hashlib
import json
import os
import resource
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

import psutil

from analizator.fsbackend import FS_LIMITS, TASK
from analizator.imageio.ewf_writer import EwfWriter
from analizator.known import digests_from
from analizator.scan_resources import available_memory
from analizator.worker.evidence import FileSetHandler
from analizator.worker.supervisor import run_worker

ROOT = Path(__file__).resolve().parents[1]
WINDOWS = 8
NTFS_SIZE = 8 << 20
CACHE_BYTES = 16 << 20
MAX_FILE = 4 << 20
EXPECTED_SKIP = "/$BadClus:$Bad: skipped, size 8384512 exceeds 4194304"
SMALL_FILE_SHA = "4355a46b19d348dc2f57c046f8ef63d4538ebb936000f3c9ee954a27460dd865"
COUNTS = (1, 2, 4)
ORDERS = (COUNTS, COUNTS[::-1], (2, 4, 1))


class ReadMeter:
    def __init__(self, shared):
        self.shared = shared
        self.requests = self.bytes_served = 0

    def stat(self, index):
        return self.shared.stat(index)

    def __call__(self, req):
        data = self.shared(req)
        self.requests += 1
        self.bytes_served += len(data)
        return data


def fixture(directory):
    fixture_path = ROOT / "tests/data/ntfs_idx.raw.gz"
    with fixture_path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != (
                "d4e53f6fe130b3402fbbc2953c15ce06267055075dfcb44bad70b6ee3929f3b0"):
            raise ValueError("unexpected bundled NTFS fixture checksum")
    with gzip.open(fixture_path, "rb") as stream:
        media = stream.read(NTFS_SIZE + 1)
    if len(media) != NTFS_SIZE:
        raise ValueError("unexpected bundled NTFS fixture size")
    # Distinct volume windows in one compressed container. Identical windows give
    # a stable per-window reference, with no duplicate hashing inside a window.
    path = directory / "synthetic.E01"
    writer = EwfWriter(str(path), WINDOWS * NTFS_SIZE, segment_size=1 << 20)
    md5 = hashlib.md5(usedforsecurity=False)
    sha1 = hashlib.sha1(usedforsecurity=False)
    for _ in range(WINDOWS):
        writer.write(media)
        md5.update(media)
        sha1.update(media)
    writer.finish(md5.hexdigest(), sha1.hexdigest())
    return path


def cpu_seconds():
    children = resource.getrusage(resource.RUSAGE_CHILDREN)
    this = resource.getrusage(resource.RUSAGE_SELF)
    return children.ru_utime + children.ru_stime + this.ru_utime + this.ru_stime


def compare(path, lanes):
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

    def job(index):
        records = {}
        meter = ReadMeter(source)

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

        result = run_worker(TASK, limits, meter, sandbox=True, on_artifact=take,
                            params={"op": "digests", "container": "e01", "size": NTFS_SIZE,
                                    "window": [index * NTFS_SIZE, NTFS_SIZE],
                                    "count_first": False, "max_size": MAX_FILE,
                                    "ewf_cache_bytes": CACHE_BYTES})
        if result.status != "ok" or tuple(result.errors) != (EXPECTED_SKIP,) or len(records) != 47:
            raise RuntimeError(f"window {index}: {result.status}, {result.detail}, {result.errors[:3]}")
        return records, meter.requests, meter.bytes_served

    sampler = threading.Thread(target=sample_memory, daemon=True)
    sampler.start()
    try:
        with ThreadPoolExecutor(max_workers=lanes) as pool:
            windows = list(pool.map(job, range(WINDOWS)))
    finally:
        stop.set()
        sampler.join()
        source.close()
    wall = time.perf_counter() - start
    cpu = cpu_seconds() - before
    datasets, reads, sizes = zip(*windows, strict=True)
    known = datasets[0]
    if any(rows != known for rows in datasets):
        raise RuntimeError("NTFS digest coverage differs between windows")
    if known["/d/f1"][0] != 2 or known["/d/f1"][3] != SMALL_FILE_SHA:
        raise RuntimeError("Benchmark did not reach the expected small-file fixture")
    results = {"lanes": lanes, "seconds": round(wall, 4), "first_digest_s": round(first[0], 4),
               "files": WINDOWS * len(known), "logical_bytes": WINDOWS * sum(x[0] for x in known.values()),
               "ipc_reads": sum(reads), "ipc_bytes": sum(sizes), "cpu_s": round(cpu, 4),
               "peak_combined_rss": peak, "worker_memory_limit": limit}
    return results, known


def main():
    cpus = os.process_cpu_count() or 1
    print(json.dumps({"available_cpus": cpus, "recommended_max": max(1, cpus - 1),
                      "host": subprocess.check_output(["uname", "-smr"], text=True).strip()}), flush=True)
    with tempfile.TemporaryDirectory(suffix=".noindex") as work:
        path = fixture(Path(work))
        # Run in alternating order; this is a warm-cache throughput comparison, not
        # a physical-disk benchmark. Hash/read every window in each iteration.
        warmup, reference = compare(path, 1)
        print(json.dumps({"warmup": warmup}), flush=True)
        for iteration, order in enumerate(ORDERS, 1):
            for lanes in order:
                row, actual = compare(path, lanes)
                if actual != reference:
                    raise RuntimeError("digest results changed when varying worker count")
                print(json.dumps({"iteration": iteration, **row}), flush=True)


if __name__ == "__main__":
    main()
