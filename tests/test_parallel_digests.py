import time
from threading import Lock

import pytest

from analizator.contracts.types import Artifact, FileEntry
from analizator.parallel_digests import MIN_VOLUME, choose, run_ordered
from analizator.worker.digest_batch import unpack

GIB = 1 << 30


def artifact(e):
    return Artifact("detect.hashlist", "file_digest", e.path, e.mtime_ns,
                    {"size": e.size, "md5": "a" * 32, "sha1": "b" * 40, "sha256": "c" * 64})


def test_large_scan_keeps_a_core_and_respects_available_ram():
    selected = choose(MIN_VOLUME, 12, 64 * GIB, 2 * GIB)
    assert selected is not None and selected.workers == 11
    reduced = choose(MIN_VOLUME, 12, 6 * GIB, 2 * GIB)
    assert reduced is not None and 4 <= reduced.workers < 11
    assert reduced.lane_bytes * reduced.workers < 6 * GIB * 4 // 5
    assert choose(MIN_VOLUME - 1, 12, 64 * GIB, 2 * GIB) is None
    assert choose(MIN_VOLUME, 3, 64 * GIB, 2 * GIB) is None
    assert choose(MIN_VOLUME, 12, GIB, 2 * GIB) is None


def test_parallel_results_keep_walk_order_and_backpressure():
    entries = [FileEntry(f"/{n}", n, "file", 3, mtime_ns=n) for n in range(510)]
    hits, reports, walks, claimed = [], [], [], []
    lock = Lock()

    def walk(take):
        walks.append(1)
        for e in [*entries, FileEntry("/large", 800, "file", 4), FileEntry("/empty", 801, "file", 0)]:
            take(e)
        return []

    def digest(get, take):
        while batch := get():
            selected = unpack(batch, 3)
            if selected[0].inode == 0:
                time.sleep(0.06)
            for e in selected:
                with lock:
                    claimed.append(e.inode)
                take(artifact(e))
        return []

    warnings = run_ordered(workers=4, max_size=3, walk=walk, digest=digest,
                           sink=hits.append, progress=reports.append)
    assert walks == [1]
    assert len(claimed) == len(set(claimed)) == len(entries)
    assert [a.source_path for a in hits] == [e.path for e in entries]
    assert reports[-1]["files"] == len(entries) and reports[-1]["bytes"] == len(entries) * 3
    assert warnings == ["/large: skipped, size 4 exceeds 3"]


def test_parallel_silent_omission_is_not_a_complete_scan():
    def walk(take):
        take(FileEntry("/missing", 1, "file", 3))
        return []

    def digest(get, _take):
        while get():
            pass
        return []

    with pytest.raises(ValueError, match="silently omitted"):
        run_ordered(workers=4, max_size=3, walk=walk, digest=digest, sink=lambda _: None)


def test_bitlocker_key_does_not_force_serial_digest(monkeypatch, tmp_path):
    from analizator import parallel_digests
    from analizator.contracts.types import Partition
    from analizator.fsbackend import WorkerFs
    from analizator.imageio.raw import RawImage

    image = tmp_path / "synthetic.raw"
    image.write_bytes(b"synthetic test input")
    requested = []
    config = parallel_digests.Plan(4, 1 << 30)
    monkeypatch.setattr(parallel_digests, "plan", lambda *_: config)
    with RawImage(str(image)) as raw:
        for kind in ("recovery", "password", "bek", "veracrypt"):
            fs = WorkerFs(raw, Partition(0, 0, MIN_VOLUME, "none", ""), unlock=(kind, "test"))
            monkeypatch.setattr(fs, "_digests_parallel", lambda *_, method=kind: requested.append(method) or [])
            monkeypatch.setattr(fs, "_run", lambda *_, **_kw: [])
            assert fs.digests(1, lambda _: None, count_first=False) == []
    assert requested == ["recovery", "password", "bek"]


def test_worker_applies_production_size_gate_before_requesting_a_plan(monkeypatch, tmp_path):
    from analizator import parallel_digests
    from analizator.contracts.types import Partition
    from analizator.fsbackend import WorkerFs
    from analizator.imageio.raw import RawImage

    image = tmp_path / "source.raw"
    image.write_bytes(b"synthetic test input")
    requested = []
    config = parallel_digests.Plan(4, GIB)

    def plan(size, *_args, **_kwargs):
        requested.append(size)
        return config

    assert MIN_VOLUME == GIB
    monkeypatch.setattr(parallel_digests, "plan", plan)
    with RawImage(str(image)) as raw:
        short = WorkerFs(raw, Partition(0, 0, MIN_VOLUME - 1, "none", ""))
        exact = WorkerFs(raw, Partition(0, 0, MIN_VOLUME, "none", ""))
        assert short.group_plan() is None
        assert short.detector_plan("yara") is None
        assert short.mixed_plan(2, ["yara", "clamav"]) == {}
        assert exact.group_plan() is config
    assert requested == [MIN_VOLUME]
