from threading import Event

import pytest

from analizator import scan_ram as ram
from analizator.contracts.types import Partition
from analizator.fsbackend import WorkerFs
from analizator.imageio.raw import RawImage
from analizator.ipc.messages import ReadRequest
from analizator.worker.evidence import image_handler


def test_logical_size_and_headroom():
    assert ram.plan(15 * ram.GIB, 48 * ram.GIB, 16) == ram.Plan(15 * ram.GIB, 15 * ram.GIB, 4)
    assert ram.plan(15 * ram.GIB, 48 * ram.GIB, 3).loaders == 2
    assert ram.plan(15 * ram.GIB, 0, 8).capacity == 0
    assert ram.plan(100 * ram.GIB, 48 * ram.GIB, 8).capacity < 48 * ram.GIB * .8


def test_cached_single_block_boundaries(monkeypatch):
    monkeypatch.setattr(ram, "BLOCK", 8)
    cache = ram.Blocks(ram.Plan(11, 11, 1), lambda *_: pytest.fail("unexpected read"))
    cache.blocks.update({0: b"abcdefgh", 1: b"ijk"})
    assert cache.read_at(11, 0) == b""
    assert cache.hits == 0
    assert cache.read_at(3, 5) == b"defgh"
    assert cache.read_at(8, 3) == b"ijk"
    assert cache.hits == 2
    assert cache.read_at(7, 4) == b"hijk"
    assert cache.hits == 4
    with pytest.raises(ValueError):
        cache.read_at(12, 0)


def test_demand_during_prefetch(monkeypatch):
    monkeypatch.setattr(ram, "BLOCK", 8)
    blocked, release = Event(), Event()

    def read(offset, n):
        if not offset:
            blocked.set()
            assert release.wait(5)
        return bytes(range(offset, offset+n))

    cache = ram.Blocks(ram.Plan(35, 35, 2), read)
    try:
        cache.start()
        assert blocked.wait(2)
        assert cache.read_at(14, 21) == bytes(range(14, 35))
        release.set()
        assert cache.read_at(0, 35) == bytes(range(35))
        assert cache.loaded == 35
        with pytest.raises(ValueError):
            cache.read_at(34, 2)
    finally:
        release.set()
        cache.close()
    assert not cache.blocks and not any(t.is_alive() for t in cache.threads)


def test_real_raw_processes_and_window(tmp_path, monkeypatch):
    monkeypatch.setattr(ram, "BLOCK", 1024)
    monkeypatch.setattr(ram, "available_memory", lambda: 10 * ram.GIB)
    path = tmp_path / "test.dd"
    blob = bytes(range(251)) * 27
    path.write_bytes(blob)
    with RawImage(str(path)) as img:
        fs = WorkerFs(img, Partition(1, 2000, 2000, "test", ""))
        with ram.scan_ram(fs):
            cache = fs._scan_blocks
            assert cache.read_at(0, len(blob)) == blob
            assert cache.failures == 0
            handler = image_handler(img, offset=2000, length=2000, cache=cache)
            assert handler(ReadRequest(1, 1, 1111)) == blob[2001:3112]
        assert fs._scan_blocks is None and not cache.blocks


def test_failed_block_retries_only_requested_bytes(tmp_path, monkeypatch):
    path = tmp_path / "a"
    path.write_bytes(b"abcdef")
    cache = ram.Blocks(ram.Plan(6, 6, 1), lambda *_: b"bad")
    cache.start()
    try:
        with RawImage(str(path)) as img:
            handler = image_handler(img, offset=2, length=4, cache=cache)
            assert handler(ReadRequest(1, 1, 2)) == b"de"
            assert not cache.blocks
    finally:
        cache.close()


def test_parser_lanes_share_only_one_read_only_store(tmp_path):
    from analizator.worker.evidence import EvidenceReadError

    path = tmp_path / "source.dd"
    path.write_bytes(b"abcdefgh")
    calls = []
    with RawImage(str(path)) as img:
        def read(start, length):
            calls.append((start, length))
            return img.read_at(start, length)

        part = Partition(1, 2, 4, "test", "")
        parent = WorkerFs(img, part)
        cache = parent._scan_blocks = ram.Blocks(ram.Plan(8, 8, 1), read)
        cache.start()
        try:
            for index in range(3):
                lane = WorkerFs(img, part)
                parent._share_reads(lane)
                assert lane._scan_blocks is cache and lane.feed_cache is None
                handler = image_handler(img, offset=2, length=4, cache=lane._scan_blocks)
                data = handler(ReadRequest(1, index, 2))
                assert memoryview(data).readonly and data == b"cdef"[index:index+2]
                with pytest.raises(EvidenceReadError):
                    handler(ReadRequest(2, 3, 2))
                with pytest.raises(EvidenceReadError):
                    handler(ReadRequest(3, 0, 1, file=1))
            assert calls == [(0, 8)]
            assert WorkerFs(img, part)._scan_blocks is None
        finally:
            cache.close()


def test_rolling_cache_random_parallel_and_tail(monkeypatch):
    from concurrent.futures import ThreadPoolExecutor

    config = ram.plan(100 * ram.GIB, 48 * ram.GIB, 16)
    assert 0 < config.capacity < config.logical and config.capacity % ram.BLOCK == 0
    monkeypatch.setattr(ram, "BLOCK", 8)
    data = bytes(range(251))
    cache = ram.Blocks(ram.Plan(len(data), 64, 2), lambda o, n: data[o:o+n], first=120)
    cache.start()
    try:
        assert cache.read_at(120, 1) == data[120:121]
        assert cache.loaded <= 16
        with ThreadPoolExecutor(5) as pool:
            offsets = [0, 153, 212, 7, 42, 84, 125, 219] * 5
            assert list(pool.map(lambda i: cache.read_at(i, 32), offsets)) == [data[i:i+32] for i in offsets]
        assert cache.read_at(0, len(data)) == data
        with cache.lock:
            assert cache.evictions and cache.used == sum(map(len, cache.blocks.values())) <= 64
    finally:
        cache.close()


@pytest.mark.parametrize("free_gib", [24, 26, 30, 36])
def test_compact_full_image_and_smaller_parser_pools(free_gib, monkeypatch):
    from types import SimpleNamespace

    import psutil

    from analizator import scan_resources
    from analizator.parallel_digests import choose

    free = free_gib * ram.GIB
    logical = 15 * ram.GIB
    monkeypatch.setattr(psutil, "virtual_memory", lambda: SimpleNamespace(total=36 * ram.GIB, available=free))
    monkeypatch.setattr(scan_resources.Path, "read_text", lambda *_: "max")
    config = ram.plan(logical, free, 18)
    assert config == ram.Plan(logical, logical, 2, compact=True)
    with scan_resources.reserve_image(free, config.reservation(free)):
        remaining = scan_resources.available_memory()
        assert 0 < remaining * 4 // 5 <= free // 4
        assert logical + (512 << 20) + remaining * 4 // 5 <= free * 4 // 5
        workers = choose(logical, 18, remaining, 2 * ram.GIB)
        regular = choose(logical, 18, free, 2 * ram.GIB)
        assert workers and regular and workers.workers < regular.workers
    assert scan_resources.available_memory() == free


def test_compact_mode_requires_room_for_analysis():
    logical = 15 * ram.GIB
    threshold = 19 * ram.GIB * 5 // 4
    assert ram.plan(logical, threshold, 16).capacity == logical
    assert 0 < ram.plan(logical, threshold - 1, 16).capacity < logical
    assert ram.plan(logical, 48 * ram.GIB, 16) == ram.Plan(logical, logical, 4)


def test_decimal_15gb_on_36gib_machine():
    logical = 15_000_000_000
    assert ram.plan(logical, 36 * ram.GIB, 18) == ram.Plan(logical, logical, 2, compact=True)
