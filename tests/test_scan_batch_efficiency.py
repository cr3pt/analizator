from threading import Event

import pytest

from analizator.contracts.types import Artifact, FileEntry
from analizator.parallel_digests import run_ordered
from analizator.plugins.standard.signatures import HEADER_LEN, scan_signatures
from analizator.worker.digest_batch import unpack
from analizator.worker.open_progress import current_progress
from analizator.worker.tasks import scan_index

LARGE_FILE = 10 << 20


def _walk(entries):
    def walk(take):
        for entry in entries:
            take(entry)
        return []

    return walk


def test_signature_batches_charge_only_prefix_and_resume_order(monkeypatch):
    entries = [FileEntry(f"/{i}.txt", i, "file", LARGE_FILE, mtime_ns=i) for i in range(96)]
    monkeypatch.setattr(scan_index, "SAVE_INTERVAL", 0)

    class Fs:
        def read_header(self, entry, length):
            assert entry.size == LARGE_FILE
            assert length == HEADER_LEN
            return b"%PDF-1.6".ljust(length, b"\0")

    expected = list(scan_signatures(Fs(), iter(entries)))
    assert len(expected) == len(entries)

    def scan(cursor=None):
        sizes, findings, progress = [], [], []

        def engine(get, take, ack):
            while data := get():
                batch = unpack(data, None)
                sizes.append(len(batch))
                for finding in scan_signatures(Fs(), iter(batch)):
                    take(finding)
                ack({"warnings": [], "overflow": False})
            return []

        assert run_ordered(workers=3, max_size=None, walk=_walk(entries), engine=engine,
                           sink=findings.append, progress=progress.append, module="detect.signature",
                           step="signatures", engine_cursor=cursor) == []
        return sizes, findings, [event["cursor"] for event in progress if event["phase"] == "file_cursor"]

    sizes, findings, cursors = scan()
    assert sizes == [48, 48]
    assert findings == expected
    assert [mark[0] for mark in cursors] == [48, 96]
    assert scan(cursors[0]) == ([48], expected[48:], cursors[1:])


@pytest.mark.parametrize("module", ["detect.hashlist", "detect.yara"])
def test_full_file_engines_still_charge_logical_size(module):
    entries = [FileEntry(f"/{i}", i, "file", LARGE_FILE) for i in range(6)]
    sizes, findings = [], []
    max_size = (20 << 20) if module == "detect.hashlist" else None

    def consume(get, take, ack=None):
        while data := get():
            batch = unpack(data, max_size)
            sizes.append(len(batch))
            for entry in batch:
                facts = {"size": entry.size, "md5": "a" * 32, "sha1": "b" * 40, "sha256": "c" * 64}
                take(Artifact(module, "file_digest" if ack is None else "match", entry.path, data=facts))
            if ack is not None:
                ack({"warnings": [], "overflow": False})
        return []

    runner = {"digest": consume} if max_size is not None else {"engine": consume, "progress": lambda _: None}
    assert run_ordered(workers=3, max_size=max_size, walk=_walk(entries), sink=findings.append,
                       module=module, **runner) == []
    assert sizes == [1] * len(entries)
    assert [finding.source_path for finding in findings] == [entry.path for entry in entries]


def test_streamed_consumer_completion_surfaces_later_failure_without_waiting_for_head():
    entries = [FileEntry(f"/{i}.evtx", i, "file", LARGE_FILE) for i in range(2)]
    first_delivered, cancelled = Event(), Event()

    def engine(get, take, _ack):
        batch = unpack(get(), None)
        path = batch[0].path
        if path == entries[1].path:
            assert first_delivered.wait(3)
            raise ValueError("later parser failed")
        take(Artifact("windows.evtx", "evtx_event", path))
        control = current_progress()
        assert control is not None
        for _ in range(300):
            if control.cancelled():
                cancelled.set()
                return []
            cancelled.wait(0.01)
        raise TimeoutError("head parser never received cancellation")

    with pytest.raises(ValueError, match="later parser failed"):
        run_ordered(workers=3, max_size=None, walk=_walk(entries), engine=engine,
                    sink=lambda _: first_delivered.set(), progress=lambda _: None, module="windows.evtx",
                    step="evtx", stream_results=True)
    assert cancelled.is_set()
