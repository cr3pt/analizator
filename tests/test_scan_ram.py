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
