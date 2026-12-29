"""Normal/legacy NSRL passes hash large and empty streams without changing analyzer limits."""
import hashlib
import json
import sqlite3
from contextlib import closing, nullcontext

import pytest

from analizator import commands_fs
from analizator.cli import main
from analizator.contracts.types import FileEntry, Partition
from analizator.detect.hashlist import CHUNK, MAX_SIZE, HashDB, digest_files
from analizator.fsbackend import InProcessFs
from analizator.parallel_digests import run_ordered
from analizator.scan_classification import read
from analizator.worker.digest_batch import unpack
from analizator.worker.tasks.fs import TaskParamsError, validate

_SIZE = MAX_SIZE + 17
_BLOCK = b"x" * CHUNK


@pytest.mark.parametrize("legacy", [False, True])
def test_nsrl_streams_past_old_limit_and_persists_empty_hash(tmp_path, monkeypatch, capsys, legacy):
    source = tmp_path / "test.raw"
    source.write_bytes(b"synthetic volume")
    case = tmp_path / "test.noindex"
    reference = tmp_path / "reference.db"
    large = FileEntry("/large.bin", 1, "file", _SIZE)
    empty = FileEntry("/empty", 2, "file", 0)
    deleted = FileEntry("/deleted", 3, "file", 1, allocated=False)
    calls = []

    class Fs:
        fs_type = "ntfs"

        def walk(self, path="/"):
            return iter((large, empty, deleted))

        def stream_chunks(self, path, size, chunk_size):
            assert (path, size, chunk_size) == (large.path, _SIZE, CHUNK)
            for offset in range(0, size, chunk_size):
                count = min(chunk_size, size - offset)
                calls.append((offset, count))
                yield _BLOCK[:count]

        def read(self, _path, _offset, size):
            return _BLOCK[:size]

    expected = hashlib.sha256()
    for _ in range(MAX_SIZE // CHUNK):
        expected.update(_BLOCK)
    expected.update(_BLOCK[:17])
    empty_sha = hashlib.sha256(b"").hexdigest()
    with closing(HashDB(str(reference))) as ref:
        ref.import_lines("nsrl", "good", [expected.hexdigest(), empty_sha])
    part = Partition(0, 0, source.stat().st_size, "none", "")
    fs = InProcessFs(Fs())
    monkeypatch.setattr(commands_fs, "opened", lambda _a: nullcontext((None, fs, part)))
    monkeypatch.setattr(commands_fs, "SCAN_DETECTORS", [("detect.signature", "signatures")])
    args = ["scan", str(source), "--case", str(case), "--hashdb", str(reference), "--json"]
    assert main([*args, *(["--hashdb-last"] if legacy else [])]) == 0
    assert json.loads(capsys.readouterr().out)["known_files"] == 1
    assert calls == [(offset, min(CHUNK, _SIZE - offset)) for offset in range(0, _SIZE, CHUNK)]
    with closing(sqlite3.connect(case / "case.db")) as db:
        assert db.execute("SELECT path FROM known_files").fetchall() == [(large.path,)]
        assert db.execute("""SELECT f.path, route.state, h.sha256 FROM file_history_files f
            JOIN file_history_routes route USING(run_id, identity)
            LEFT JOIN file_history_hashes h USING(run_id, identity)
            WHERE route.detector='hashes' ORDER BY f.path""").fetchall() == [
                (b"/deleted", "skipped", None),
                (b"/empty", "checked", empty_sha),
                (b"/large.bin", "checked", expected.hexdigest()),
            ]


def test_parallel_unlimited_digest_feed_and_bounded_export_are_distinct():
    entries = [FileEntry("/empty", 1, "file", 0), FileEntry("/one", 2, "file", 1)]
    received = []

    class Files:
        def read(self, path, offset, size):
            return b"x"[offset:offset + size]

    def digest(get, sink):
        while packed := get():
            for e in unpack(packed, None):
                sink(read(Files(), e, None, []))
        return []

    def walk(consume):
        for entry in entries:
            consume(entry)
        return []

    warnings = run_ordered(workers=2, max_size=None, walk=walk,
                           digest=digest, sink=received.append, progress=lambda _: None,
                           hash_checkpoint=True, classify=True)
    assert not warnings
    assert [a.data["digest"]["size"] for a in received] == [0, 1]
    assert [e.path for e, _ in digest_files(Files(), entries, max_size=1)] == ["/one"]
    assert validate({"op": "digests", "size": 1, "max_size": None})["max_size"] is None
    with pytest.raises(TaskParamsError):
        validate({"op": "scan", "size": 1, "max_size": None})
