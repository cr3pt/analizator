"""Count actual walks and reads through the shared CLI feed."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from gzip import decompress
from pathlib import Path
from threading import Event
from types import SimpleNamespace

import pytest

from analizator import commands_fs, parallel_digests
from analizator.casedb import CaseDB
from analizator.cli import main
from analizator.contracts.types import FileEntry, Partition
from analizator.fsbackend import WorkerFs
from analizator.scan_catalog import ScanCatalog
from analizator.scan_resume import Checkpoint
from analizator.worker.digest_batch import feed
from analizator.worker.tasks import scan_index
from analizator.worker.tasks.fs import validate
from analizator.worker.tasks.fs_progress import Tracker
from analizator.worker.tasks.fs_scan import scan_artifacts
from tests.memory_build import minidump


def test_catalog_is_seen_before_the_volume_walk_finishes():
    entries = [FileEntry(f"/{n}", n, "file", 100) for n in range(10)]
    entered, first, release = Event(), Event(), Event()
    c = ScanCatalog()

    def physical(emit):
        emit(entries[0])
        entered.set()
        assert release.wait(5)
        for e in entries[1:]:
            emit(e)
        return ["one read warning"]

    def fail(_):
        pytest.fail("reader attempted another physical walk")

    got, received = [], []

    def follower(e):
        received.append(e)
        first.set()

    with ThreadPoolExecutor(max_workers=2) as pool:
        a = pool.submit(c.walk, physical, got.append)
        assert entered.wait(5)
        b = pool.submit(c.walk, fail, follower)
        try:
            assert first.wait(5)
            assert received == entries[:1]
            assert not c.complete()
        finally:
            release.set()
        assert a.result(5) == b.result(5) == ["one read warning"]
    assert got == received == list(c.replay()) == entries
    assert c.complete()


def test_catalog_overflow_falls_back_without_loss_or_duplication():
    entries = [FileEntry(f"/{n}", n, "file", 100) for n in range(10)]
    walks = 0

    def physical(emit):
        nonlocal walks
        walks += 1
        for e in entries:
            emit(e)
        return []

    c = ScanCatalog(budget=1024)
    one, two = [], []
    c.walk(physical, one.append)
    c.walk(physical, two.append)
    assert c.overflow and not c.complete() and walks == 2 and one == two == entries


@pytest.mark.parametrize("interrupt", [False, True])
def test_cli_dispatches_renamed_dumps_and_evtx_from_one_header(tmp_path, monkeypatch, capsys, interrupt):
    source = tmp_path / "source.raw"
    source.write_bytes(b"fixture")
    path = tmp_path / "case"
    evtx = decompress((Path(__file__).parent / "data" / "evtx" / "system.evtx.gz").read_bytes())
    data = {
        "/archive.jpg": minidump(["C:\\Windows\\lsass.exe"], []),
        "/not-a-dump.dmp": b"N" * 200,
        "/log": evtx,
        "/plain.txt": b"A" * 5000,
    }
    entries = [FileEntry(name, n, "file", len(body)) for n, (name, body) in enumerate(data.items(), 1)]
    part = Partition(0, 0, 15 << 30, "none", "")
    fs = WorkerFs(SimpleNamespace(info=lambda: SimpleNamespace(path=str(source))), part)
    counts = Counter()

    def read(name, off, size):
        if off == 0:
            counts[name] += 1
        return data[name][off:off + size]

    def worker(lane, params, *, on_entry=None, on_artifact=None, on_progress=None, files=None, wrap=None, **_):
        lane.fs_type = "mock"
        if params["op"] == "walk":
            counts["walk"] += 1
            for entry in entries:
                on_entry(entry)
            return []
        assert params["scan_header_routes"] == ["evtx", "minidump"]
        p = validate({**params, "size": part.length, "progress": True})
        channel = SimpleNamespace(read=lambda *_: wrap(None).get())
        errors = []
        for art in scan_artifacts(SimpleNamespace(read=read), p, errors, None, Tracker(on_progress),
                                  feed_entries=lambda done: feed(channel, None, done)):
            on_artifact(art)
        return errors

    monkeypatch.setattr(WorkerFs, "_run", worker)
    monkeypatch.setattr(WorkerFs, "detector_plan", lambda _, _det: parallel_digests.Plan(3, 1 << 30))
    monkeypatch.setattr(commands_fs, "opened", lambda _: nullcontext((fs._img, fs, part)))
    monkeypatch.setattr(commands_fs, "SCAN_DETECTORS", [
        ("detect.signature", "signatures"), ("windows.evtx", "evtx"), ("windows.minidump", "minidump"),
    ])
    monkeypatch.setattr(parallel_digests, "BATCH_ENTRIES", 1)
    monkeypatch.setattr(scan_index, "SAVE_INTERVAL", 0)

    args = ["scan", str(source), "--case", str(path), "--progress", "--json"]
    if interrupt:
        original = Checkpoint.publish

        def stop_after_commit(job, state=None, **kwargs):
            original(job, state, **kwargs)
            if state and (mark := state.get("file_cursor")) and mark.get("header_routes"):
                assert mark["cursor"][0] == 1
                raise KeyboardInterrupt

        with monkeypatch.context() as interrupted:
            interrupted.setattr(Checkpoint, "publish", stop_after_commit)
            with pytest.raises(KeyboardInterrupt):
                main(args)
        counts.clear()
    assert main(args) == 0, capsys.readouterr().err
    assert counts["walk"] == 1
    assert counts["/archive.jpg"] == (0 if interrupt else 1)
    assert counts["/log"] == counts["/plain.txt"] == counts["/not-a-dump.dmp"] == 1
    db = CaseDB(path / "case.db")
    try:
        artifacts = list(db.artifacts())
    finally:
        db.close()
    assert [a["source_path"] for a in artifacts if a["kind"] == "minidump"] == ["/archive.jpg"]
    assert {a["source_path"] for a in artifacts if a["module"] == "windows.evtx"} == {"/log"}
