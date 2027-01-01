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


def test_parallel_digest_checkpoint_skips_file_content(monkeypatch):
    from analizator import parallel_digests
    from analizator.worker.digest_batch import unpack
    from analizator.worker.tasks import scan_index

    monkeypatch.setattr(scan_index, "SAVE_INTERVAL", 0)
    monkeypatch.setattr(parallel_digests, "BATCH_ENTRIES", 2)
    entries = [FileEntry(f"/{i}", i, "file", 3) for i in range(20)]
    reads = []
    marks = []

    def walk(take):
        for entry in entries:
            take(entry)
        return []

    def digest(get, take):
        while batch := get():
            for e in unpack(batch, 3):
                reads.append(e.path)
                take(Artifact("detect.hashlist", "file_digest", e.path, e.mtime_ns,
                              {"size": 3, "md5": "0" * 32, "sha1": "0" * 40, "sha256": "0" * 64}))
        return []

    def progress(event):
        if event["phase"] == "hash_cursor":
            marks.append(event["cursor"])
            raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        run_ordered(workers=3, max_size=3, walk=walk, digest=digest, sink=lambda _: None,
                    progress=progress, hash_checkpoint=True)
    assert marks[0][0] == 2

    reads.clear()
    rows = []
    run_ordered(workers=4, max_size=3, walk=walk, digest=digest, sink=rows.append,
                progress=lambda _: None, hash_checkpoint=True, hash_cursor=marks[0])
    assert sorted(reads) == sorted(e.path for e in entries[2:])
    assert [row.source_path for row in rows] == [e.path for e in entries[2:]]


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


def test_multiformat_detector_accepts_only_registered_result_modules():
    entries = [FileEntry(f"/{n}", n, "file", 100) for n in range(3)]
    allowed = ("browser.deep_search", "windows.evtx", "windows.registry.deep_search")

    def walk(take):
        for entry in entries:
            take(entry)
        return []

    def make_engine(modules):
        def scan(get, take, ack):
            while batch := get():
                for e in unpack(batch, None):
                    take(Artifact(modules[e.inode], "sample", e.path))
                ack({"warnings": [], "overflow": False})
            return []
        return scan

    def go(engine):
        found = []
        run_ordered(workers=2, max_size=None, walk=walk, engine=engine, sink=found.append,
                    progress=lambda _: None, module=allowed[0], allowed_modules=allowed,
                    step="deep_formats", stream_results=True)
        return found

    assert [a.module for a in go(make_engine(allowed))] == list(allowed)
    with pytest.raises(ValueError, match="outside its assigned scan batch"):
        go(make_engine((allowed[0], "unexpected", allowed[2])))


def test_feed_cache_separates_segments_skips_short_reads_and_evicts():
    from analizator.ipc.messages import ReadRequest
    from analizator.parallel_digests import FeedHandler, ReadCache

    requests = []

    def source(req):
        requests.append(req)
        if req.offset == 9:
            raise OSError("read failed")
        if req.offset == 8:
            return b"x"
        return bytes([req.file]) * req.length

    cache = ReadCache(388)
    first, second = (FeedHandler(source, Lock(), cache=cache) for _ in range(2))
    assert first(ReadRequest(0, 0, 4)) == second(ReadRequest(1, 0, 4)) == bytes(4)
    assert len(requests) == 1
    assert second(ReadRequest(2, 0, 4, 1)) == bytes([1]) * 4
    assert first(ReadRequest(3, 0, 4)) == bytes(4)
    for i in range(2):
        assert first(ReadRequest(i, 8, 4)) == b"x"
        with pytest.raises(OSError):
            second(ReadRequest(i, 9, 4))
    assert len(requests) == 7
    assert cache.used <= cache.budget and cache.hits == 1 and cache.reused == 4


def test_dispatch_with_delayed_checkpoint_and_cancellation():
    import sqlite3
    from contextlib import closing

    from analizator.scan_pipeline import Pipeline

    entries = [FileEntry(f"/{i}", i, "file", 100) for i in range(2050)]
    with closing(sqlite3.connect(":memory:")) as db:
        received = []
        pipe = Pipeline(db)
        with pipe.run({"one": lambda: pipe.walk("one", pipe.forward(received.append))}, []):
            for entry in entries:
                pipe.stage(entry)
            assert not received
            pipe.publish()
        assert received == entries

        pipe = Pipeline(db)
        with pytest.raises(KeyboardInterrupt), pipe.run({"one": lambda: pipe.walk("one", received.append)}, []):
            raise KeyboardInterrupt
        assert all(job.done() for job in pipe.jobs)


def test_shared_ranges_read_only_gaps_across_pages():
    from analizator.ipc.messages import ReadRequest
    from analizator.parallel_digests import ReadCache

    cache = ReadCache(1 << 20)
    body = bytes(range(251)) * 1000
    calls = []

    def source(req):
        calls.append((req.offset, req.length))
        return body[req.offset:req.offset + req.length]

    def read(start, length):
        assert cache.read(source, ReadRequest(1, start, length)) == body[start:start + length]

    read(65000, 800)
    read(64900, 1000)
    read(64950, 900)
    read(65800, 200)
    assert calls == [(65000, 800), (64900, 100), (65800, 100), (65900, 100)]
    assert cache.reused == 1800
    assert cache.used <= cache.budget


@pytest.mark.parametrize("bad", [0, 50])
def test_read_failure_is_checkpointed_and_delivered_in_order(monkeypatch, bad):
    from analizator.scan_classification import read
    from analizator.worker.tasks import scan_index

    monkeypatch.setattr(scan_index, "SAVE_INTERVAL", 0)
    files = [FileEntry(f"/{n}", n + 1, "file", 10) for n in range(240)]

    class Source:
        def read(self, path, offset, length):
            if path == f"/{bad}":
                raise OSError("unreadable")
            return bytes(length)

    def walk(emit):
        for entry in files:
            emit(entry)
        return []

    def digest(get, sink):
        errors = []
        while data := get():
            for e in unpack(data, None):
                sink(read(Source(), e, None, errors))
        return errors

    output, updates = [], []
    errors = run_ordered(workers=2, max_size=None, walk=walk, digest=digest, sink=output.append,
                         progress=updates.append, hash_checkpoint=True, classify=True, dispatch=True)
    assert errors and len(output) == len(files)
    assert output[bad].data["hash_reason"] == "read" and output[bad].data["digest"] is None
    assert [u["cursor"][0] for u in updates if u["phase"] == "hash_cursor"] == [48, 96, 144, 192, 240]


def test_classification_warning_cannot_replace_missing_packet():
    def walk(emit):
        emit(FileEntry("/missing", 1, "file", 10))
        return []

    def digest(get, _sink):
        while get():
            pass
        return ["read error"]

    with pytest.raises(ValueError, match="incomplete classification"):
        run_ordered(workers=2, max_size=None, walk=walk, digest=digest, sink=lambda _: None, classify=True)


def test_serial_cursor_survives_reported_failure(monkeypatch):
    from types import SimpleNamespace

    from analizator.worker.tasks import scan_index
    from analizator.worker.tasks.fs import digest_artifacts
    from analizator.worker.tasks.fs_progress import Tracker

    monkeypatch.setattr(scan_index, "SAVE_INTERVAL", 0)

    def read(path, offset, length):
        if path == "/0":
            raise OSError("test")
        return bytes(length)

    fs = SimpleNamespace(read=read, walk=lambda _: (FileEntry(f"/{n}", n+1, "file", 10) for n in range(3)))
    params = dict(path="/", max_size=None, count_first=False, hash_checkpoint=True, digest_classify=True)
    errors, updates = [], []
    results = list(digest_artifacts(fs, params, errors, Tracker(updates.append)))
    assert errors and results[0].data["hash_reason"] == "read"
    assert [u["cursor"][0] for u in updates if u["phase"] == "hash_cursor"] == [1, 2, 3]
