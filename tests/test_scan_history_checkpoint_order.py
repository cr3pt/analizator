"""A committed worker cursor must not outrun the history of the files it skips on resume."""
import sqlite3
from types import SimpleNamespace

import pytest

from analizator.contracts.types import FileEntry
from analizator.file_scan_history import begin, file_history
from analizator.scan_history_trace import Buffer, Trace, unpack
from analizator.worker.digest_batch import pack
from analizator.worker.tasks import scan_index
from analizator.worker.tasks.fs import digest_artifacts
from analizator.worker.tasks.fs_progress import Tracker
from analizator.worker.tasks.fs_scan import scan_artifacts

_SOURCE = "7" * 64
_PAYLOAD = b"%PDF-1.6"
_TEST = FileEntry("/test.pdf", 2, "file", len(_PAYLOAD))
_OLD = FileEntry("/previous.pdf", 1, "file", len(_PAYLOAD))


@pytest.mark.parametrize("mode, wanted", [
    ("legacy-signatures", "signature_cursor"),
    ("file-signatures", "file_cursor"),
    ("parallel-detector", "file_batch"),
    ("hash-cursor", "hash_cursor"),
    ("parallel-hashes", "next-feed"),
])
def test_checkpoint_can_resume_with_history_already_received(monkeypatch, mode, wanted):
    monkeypatch.setattr(scan_index, "SAVE_INTERVAL", 0)
    detector = "hashes" if "hash" in mode else "signatures"
    db = sqlite3.connect(":memory:")
    begin(db, run_id="attempt", source_id=_SOURCE, job_key="disk:plan",
          detectors=[detector], origin={})
    buffer = Buffer(db, "attempt")
    trace = Trace(lambda data: buffer.add(unpack(data, frozenset({detector}))))

    def observe(data):
        if data.get("phase") == wanted:
            buffer.drain(force=True)
            db.commit()
            raise KeyboardInterrupt

    es = [_OLD, _TEST] if mode == "legacy-signatures" else [_TEST]
    fs = SimpleNamespace(walk=lambda _path="/": iter(es), read=lambda _p, off, n: _PAYLOAD[off:off + n])
    progress = Tracker(observe)
    errors: list[str] = []

    def detector_feed(done):
        yield _TEST
        done()

    def digest_feed(_offset, _length, _index):
        if not requests:
            requests.append(1)
            return pack([_TEST], 100)
        observe({"phase": "next-feed"})
        return b""

    if detector == "hashes":
        requests: list[int] = []
        params = {"max_size": 100, "count_first": False, "path": "/"}
        if mode == "hash-cursor":
            params["hash_checkpoint"] = True
        else:
            params["digest_feed"] = True
        results = digest_artifacts(fs, params, errors, progress, trace=trace,
                                   ch=SimpleNamespace(read=digest_feed))
    else:
        params = {"detectors": ["signatures"], "scan_no_precount": True}
        if mode == "legacy-signatures":
            previous = scan_index.FileCursor()
            previous.advance(_OLD)
            params["cursor"] = previous.mark()
        results = scan_artifacts(fs, params, errors, tracker=progress, trace=trace,
                                 feed_entries=detector_feed if mode == "parallel-detector" else None)
    with pytest.raises(KeyboardInterrupt):
        list(results)
    assert not errors
    item, = file_history(db, source_id=_SOURCE, path=_TEST.path)
    route, = item["routes"]
    assert route["detector"] == detector and route["state"] == "checked"
    assert item["file_type"] == ("pdf" if detector == "signatures" else None)
