import json

import pytest

from analizator.contracts.types import FileEntry
from analizator.worker.bootstrap import TMP_ENV
from analizator.worker.digest_batch import BATCH_FILE, MAX_BATCH_ENTRIES, pack, unpack
from analizator.worker.tasks.fs import TaskParamsError, digest_artifacts, validate


def test_private_batch_dispatch_only_reads_assigned_entries(monkeypatch, tmp_path):
    entries = [FileEntry("/a", 1, "file", 3), FileEntry("/b.txt:s", 2, "file", 3)]
    payload = pack(entries, 3)
    assert unpack(payload, 3) == entries
    (tmp_path / BATCH_FILE).write_bytes(payload)
    monkeypatch.setenv(TMP_ENV, str(tmp_path))
    got = []

    class Fs:
        def walk(self, *_):
            raise AssertionError("digest batch must not traverse the directory tree")

        def read(self, path, offset, size):
            got.append((path, offset, size))
            return b"abc"

    p = validate({"op": "digests", "size": 20, "count_first": False, "digest_batch": True, "max_size": 3})
    assert [a.source_path for a in digest_artifacts(Fs(), p, [])] == [e.path for e in entries]
    assert got == [("/a", 0, 3), ("/b.txt:s", 0, 3)]


def test_batch_limits_and_scope():
    entry = FileEntry("/a", 1, "file", 3)
    with pytest.raises(ValueError):
        pack([entry] * (MAX_BATCH_ENTRIES + 1), 3)
    with pytest.raises(ValueError):
        pack([entry], 2)
    with pytest.raises(ValueError):
        unpack(json.dumps([{"path": "/test", "size": True}]).encode(), 3)
    for extra in ({"count_first": True}, {"op": "scan"}, {"path": "/a"}, {"digest_batch": 1}):
        with pytest.raises(TaskParamsError):
            validate({"op": "digests", "size": 20, "count_first": False, "digest_batch": True, **extra})


def test_digest_feed_finishes_on_empty_payload():
    from unittest.mock import Mock, call

    from analizator.worker.digest_batch import CONTROL_FILE, MAX_BATCH_BYTES, feed

    a, b = FileEntry("/a", 1, "file", 3), FileEntry("/b", 2, "file", 3)
    ch = Mock()
    ch.read.side_effect = [pack([a], 3), pack([b], 3), b""]
    assert list(feed(ch, 3)) == [a, b]
    assert ch.read.call_args_list == [call(0, MAX_BATCH_BYTES, CONTROL_FILE)] * 3
    with pytest.raises(TaskParamsError):
        validate({"op": "digests", "size": 20, "count_first": False, "digest_batch": True, "digest_feed": True})
