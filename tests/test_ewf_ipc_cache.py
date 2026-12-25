"""Synthetic IPC reads of E01/Ex01 segments, with no native decoder required."""
import unittest
from collections import OrderedDict
from unittest.mock import Mock, patch

from analizator.ipc.messages import MAX_READ
from analizator.worker.container import RemoteBlob, RemoteReadError, _EwfBlob

PAGE = _EwfBlob.PAGE
BASE = 5 << 30


def data(offset, n, file):
    pattern = bytes(range(251))
    i = (offset + file) % len(pattern)
    return (pattern * (n // len(pattern) + 2))[i:i + n]


class EwfCache(unittest.TestCase):
    def setUp(self):
        self.pages = OrderedDict()
        self.channel = Mock()
        self.channel.read.side_effect = data
        self.blob = _EwfBlob(self.channel, 0, BASE + 128 * PAGE + 17, self.pages)

    def test_sparse_probes_bound_traffic_and_preserve_bytes(self):
        old = Mock()
        old.read.side_effect = data
        baseline = RemoteBlob(old, 0, self.blob.size)
        for i in range(24):
            offset = BASE + 5 * PAGE * i + 13
            self.assertEqual(self.blob.pread(76, offset), baseline.pread(76, offset))
            self.assertEqual(self.blob.pread(11, offset + 3), data(offset + 3, 11, 0))
        self.assertEqual(self.channel.read.call_count, 24)
        self.assertEqual(sum(c.args[1] for c in self.channel.read.call_args_list) * 4,
                         sum(c.args[1] for c in old.read.call_args_list))

    def test_adjacent_chunks_batch_and_reuse_pages(self):
        for i in range(10):
            offset = BASE + i * (PAGE // 2)
            self.assertEqual(self.blob.pread(PAGE // 2, offset), data(offset, PAGE // 2, 0))
        self.assertEqual([c.args[1] for c in self.channel.read.call_args_list], [PAGE, 4 * PAGE])
        self.assertEqual(self.blob.pread(99, BASE + PAGE - 3), data(BASE + PAGE - 3, 99, 0))
        self.assertEqual(self.channel.read.call_count, 2)

    def test_shared_lru_isolates_segments_and_respects_budget(self):
        other = _EwfBlob(self.channel, 1, self.blob.size, self.pages)
        with patch.object(_EwfBlob, "CAPACITY", 4):
            for i in range(10):
                for index, blob in enumerate((self.blob, other)):
                    self.assertEqual(blob.pread(10, i * PAGE), data(i * PAGE, 10, index))
                self.assertLessEqual(len(self.pages), 4)
            self.assertNotIn((0, 0), self.pages)
            other.close()
            self.assertEqual(list(self.pages), [(0, 8 * PAGE), (0, 9 * PAGE)])
            with self.assertRaises(ValueError):
                other.pread(1, 0)

    def test_eof_and_large_direct_reads(self):
        end = self.blob.size
        self.assertEqual(self.blob.pread(64, end - 7), data(end - 7, 7, 0))
        self.assertEqual(self.blob.pread(1, end + 1), b"")
        self.assertEqual(self.blob.pread(0, 1), b"")
        self.channel.read.assert_called_once_with(end - 17, 17, 0)
        self.assertEqual(self.blob.pread(MAX_READ + 1, 1), data(1, MAX_READ + 1, 0))
        self.assertEqual([c.args[1] for c in self.channel.read.call_args_list], [17, MAX_READ, 1])

    def test_incomplete_windows_are_never_cached(self):
        self.channel.read.side_effect = [b"a", b""]
        with self.assertRaises(RemoteReadError):
            self.blob.pread(11, BASE)
        self.assertFalse(self.pages)
        self.channel.read.side_effect = data
        self.assertEqual(self.blob.pread(11, BASE), data(BASE, 11, 0))


def test_larger_bounded_cache_reuses_bytes_across_repeated_walk():
    from analizator.scan_resources import cache_budget, ewf_cache_bytes

    b = cache_budget(2 << 30, 8 << 30)
    assert b == 512 << 20
    # Keep the full existing index when memory is available.
    assert ewf_cache_bytes(b, 384 << 20) == 128 << 20
    assert ewf_cache_bytes(b) == 512 << 20
    assert ewf_cache_bytes(cache_budget(2 << 30, 10 << 20), 8 << 20) == 8 << 20
    assert ewf_cache_bytes(0) == 256 << 10

    def trace(capacity):
        channel = Mock()
        channel.read.side_effect = data
        blob = _EwfBlob(channel, 0, 320 * PAGE, OrderedDict(), capacity)
        for _ in range(2):
            for i in range(320):
                offset = i * PAGE + 29
                assert blob.pread(64, offset) == data(offset, 64, 0)
        return channel.read.call_count

    assert trace(_EwfBlob.CAPACITY) == 640
    assert trace(ewf_cache_bytes(b) // PAGE) == 320


def test_worker_applies_extra_cache_only_to_ewf_scan_and_hash(monkeypatch):
    from pathlib import Path

    import pytest

    from analizator.contracts.types import Partition
    from analizator.fsbackend import WorkerFs
    from analizator.isolated import IsolatedImage
    from analizator.worker import supervisor
    from analizator.worker.tasks.fs import TaskParamsError, validate

    pytest.importorskip("pyewf")
    captured = []
    monkeypatch.setattr("analizator.scan_resources.available_memory", lambda: 8 << 30)

    def fake_run(*args, params, **kwargs):
        captured.append(validate(params))
        return supervisor.WorkerResult("ok")

    monkeypatch.setattr(supervisor, "run_worker", fake_run)
    path = Path(__file__).parent / "data/ext2.E01"
    with IsolatedImage(str(path), "e01") as image:
        fs = WorkerFs(image, Partition(0, 0, 123, "none", ""))
        fs.digests(123, lambda _: None, count_first=False)
        fs.scan(["signatures"], lambda _: None)
        fs.scan(["signatures"], lambda _: None, streaming=True)
        fs.probe()
    digest, scan, streaming, probe = captured
    assert digest["ewf_cache_bytes"] == 512 << 20
    assert (scan["index_bytes"], scan["ewf_cache_bytes"]) == (384 << 20, 128 << 20)
    assert (streaming["index_bytes"], streaming["ewf_cache_bytes"]) == (0, 16 << 20)
    assert "ewf_cache_bytes" not in probe
    for changes in ({"ewf_cache_bytes": True}, {"ewf_cache_bytes": 1 << 30}, {"op": "probe"}):
        with pytest.raises(TaskParamsError):
            validate({**digest, **changes})
