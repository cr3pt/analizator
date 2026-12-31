"""Parity-checked microbenchmarks. No user case or disk image is read."""
import mmap
import random
import tracemalloc
from statistics import median
from tempfile import TemporaryFile
from time import perf_counter_ns
from unittest.mock import patch

from analizator import scan_priority, scan_ram
from analizator.artifacts import ntfs_record
from analizator.gui import incident_links
from analizator.plugins.standard import ntfs_usn, signatures
from tests import ntfs_build


def measure(label, module, attr, operation):
    if getattr(module, attr) is None:
        raise RuntimeError(f"missing native kernel {attr}")
    with patch.object(module, attr, None):
        expected = operation()
    if operation() != expected:
        raise ValueError(f"{label} result mismatch")
    python, rust = [], []
    for _ in range(7):
        with patch.object(module, attr, None):
            start = perf_counter_ns()
            result = operation()
            python.append(perf_counter_ns()-start)
        if result != expected:
            raise ValueError(f"{label} Python result mismatch")
        del result
        start = perf_counter_ns()
        result = operation()
        rust.append(perf_counter_ns()-start)
        if result != expected:
            raise ValueError(f"{label} Rust result mismatch")
        del result
    print(f"{label:16} {median(python)/1e6:8.3f} {median(rust)/1e6:8.3f} ms  {median(python)/median(rust):.2f}x")


def mapped_queries(fd, queries):
    # Each call includes opening and closing the mapping and any index build.
    with mmap.mmap(fd, 0, access=mmap.ACCESS_READ) as mm:
        index = scan_priority.unpack(mm)
        return [q in index for q in queries]


def mapped_peak(fd, queries):
    # Trace separately so allocation tracking cannot distort the timed runs.
    if tracemalloc.is_tracing():
        return None
    tracemalloc.start()
    try:
        mapped_queries(fd, queries)
        return tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


def main():
    print("Operation          Python     Rust")
    times = (1, 2, 3, 4)
    name = ntfs_build.fn("Zażółć.txt", 5, times)
    si = ntfs_build.si(times)
    measure("MFT filename", ntfs_record, "_native_filename", lambda: [ntfs_record._filename(name) for _ in range(10000)])
    measure("MFT clocks", ntfs_record, "_native_times", lambda: [ntfs_record._times(si, 0) for _ in range(10000)])
    rng = random.Random(273)
    headers = [rng.randbytes(512) for _ in range(10000)] + [b"%PDF-1.6", b"MZ"+bytes(62)]*1000
    measure("signatures", signatures, "_native_rules", lambda: [signatures.identify(h) for h in headers])
    keys = sorted(rng.randbytes(32) for _ in range(100000))
    queries = keys[::20] + [rng.randbytes(32) for _ in range(5000)]
    index = scan_priority.unpack(b"".join(keys))
    measure("NSRL bytes", scan_priority, "_contains_key", lambda: [q in index for q in queries])
    with TemporaryFile() as f:
        f.write(b"".join(keys))
        f.flush()
        fd = f.fileno()
        for batch in (queries[:5] + queries[-5:], queries):
            measure(f"mmap new {len(batch)}", scan_priority, "_contains_key",
                    lambda batch=batch: mapped_queries(fd, batch))
            with patch.object(scan_priority, "_contains_key", None):
                python_peak = mapped_peak(fd, batch)
            rust_peak = mapped_peak(fd, batch)
            if python_peak is not None and rust_peak is not None:
                print(f"  traced bytes   {python_peak:8} {rust_peak:8}")
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            index = scan_priority.unpack(mm)
            measure("mmap warm 10000", scan_priority, "_contains_key", lambda: [q in index for q in queries])
    for sig, size in ((b"FILE", 1024), (b"RCRD", 4096)):
        raw = ntfs_build.with_fixup(bytearray(sig + bytes(size-4)), 48, size//512)
        measure(sig.decode(), ntfs_record, "_fixup", lambda raw=raw, sig=sig: [ntfs_record.apply_fixup(raw, sig) for _ in range(4000)])
    raw = ntfs_build.usn_v2(2, 1700000000000000000, "sample.txt", 256, 1, 2)*10000
    measure("USN v2", ntfs_usn, "_usn",
            lambda: list(ntfs_usn.iter_usn(lambda p, n: raw[p:p+n], len(raw))))
    events = [(i, i, i//2, 1 if i%2 else 11) for i in range(50000)]
    rng.shuffle(events)
    measure("incident links", incident_links, "_file_links", lambda: incident_links._pairs(events))
    block = scan_ram.BLOCK
    cache = scan_ram.Blocks(scan_ram.Plan(block*2, block*2, 1), lambda p, n: bytes(n))
    cache.blocks.update({0: bytes(block), 1: b"x"*block})
    measure("RAM two blocks", scan_ram, "_join_blocks", lambda: cache.read_at(block//2, block))


if __name__ == "__main__":
    main()
