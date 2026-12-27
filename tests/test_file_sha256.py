import hashlib
from dataclasses import replace
from types import SimpleNamespace

import pytest

from analizator.contracts.types import Artifact, FileEntry, Partition
from analizator.fsbackend import WorkerFailed, WorkerFs
from analizator.worker.tasks.file_sha256 import calculate
from analizator.worker.tasks.fs import validate


@pytest.mark.parametrize("data", [b"", b"selected stream"])
def test_worker_hashes_only_matching_allocated_file_and_checks_completeness(data):
    entry = FileEntry("/picture.jpg:metadata", 99, "file", len(data))
    stat = lambda _: entry  # noqa: E731
    reads = []

    def stream(path, size, _chunk):
        reads.append((path, size))
        yield data[:2]
        yield data[2:]

    fs = SimpleNamespace(stat=stat, stream_chunks=stream)
    assert calculate(fs, entry.path, [entry.inode, entry.size]) == hashlib.sha256(data).hexdigest()
    assert reads == ([(entry.path, len(data))] if data else [])
    for member in (replace(entry, allocated=False), replace(entry, inode=77), replace(entry, kind="symlink"),
                   replace(entry, size=1 + len(data))):
        fs.stat = lambda _, member=member: member
        with pytest.raises(ValueError, match="selected file"):
            calculate(fs, entry.path, [entry.inode, entry.size])

    if data:
        fs.stat = stat
        fs.stream_chunks = lambda *_: iter([data[:-1]])
        with pytest.raises(OSError, match="could not be read completely"):
            calculate(fs, entry.path, [entry.inode, entry.size])
        values = iter([entry, replace(entry, mtime_ns=1)])
        fs.stat = lambda _: next(values)
        fs.stream_chunks = lambda *_: iter([data])
        with pytest.raises(OSError, match="file changed"):
            calculate(fs, entry.path, [entry.inode, entry.size])


def test_worker_params_only_accept_file_hash_identity_for_exact_path():
    params = {"op": "file_sha256", "size": 20, "path": "/test", "file_identity": [3, 10]}
    assert validate(params)["op"] == "file_sha256"
    for patch in ({"op": "read"}, {"file_identity": [True, 10]}, {"path": "/dir/../test"},
                  {"path": "/"}, {"file_identity": None}):
        with pytest.raises(ValueError):
            validate({**params, **patch})


@pytest.mark.parametrize(("path", "value", "errors"), [
    ("/another", "a" * 64, []),
    ("/chosen", "x" * 64, []),
    ("/chosen", "a" * 64, ["partial read"]),
])
def test_parent_never_uses_hash_for_other_file_or_failed_read(monkeypatch, path, value, errors):
    fs = WorkerFs(None, Partition(7, 0, 100, "test", ""))
    def run(params, *, on_artifact, meta_kind, limits):
        assert params == {"op": "file_sha256", "path": "/chosen", "file_identity": [1, 10]}
        assert meta_kind == "file_sha256" and limits.max_artifacts == 16
        on_artifact(Artifact("worker.fs", "file_sha256", path, None, {"sha256": value}))
        return errors

    monkeypatch.setattr(fs, "_run", run)
    with pytest.raises(WorkerFailed):
        fs.file_sha256("/chosen", (1, 10))


def test_hash_request_dispatches_through_worker_and_validates_reply(monkeypatch):
    from analizator.worker.tasks import fs, fs_crypto

    path, content = "/nazwa.pdf", b"fixture file contents"
    entry = FileEntry(path, 7, "file", len(content))
    target = SimpleNamespace(fs_type="ntfs", stat=lambda _: entry,
                             read=lambda _p, off, count: content[off:off + count])
    part = Partition(3, 0, 100, "test", "")
    backend = WorkerFs(None, part)

    def simulate_worker(params, *, on_artifact, meta_kind, limits):
        def receive(msg):
            assert msg.module == "worker.fs"
            if msg.kind == meta_kind:
                on_artifact(msg)

        fs.run(SimpleNamespace(artifact=receive), validate({**params, "size": part.length}), lambda *_: target)
        return []

    monkeypatch.setattr(backend, "_run", simulate_worker)
    monkeypatch.setattr(fs_crypto, "layer", lambda _ch, img, _p, _secret: img)
    assert backend.file_sha256(path, (7, len(content))) == hashlib.sha256(content).hexdigest()
