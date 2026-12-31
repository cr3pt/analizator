"""Count actual walks and reads through the shared CLI feed."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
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
from analizator.scan_resume import checkpoint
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


@pytest.mark.parametrize("mode", ["serial", "parallel", "resource-retry"])
def test_cli_resumes_legacy_shared_header_pass(tmp_path, monkeypatch, capsys, mode):
    source = tmp_path / "source.raw"
    source.write_bytes(b"fixture")
    path = tmp_path / "case.noindex"
    evtx = decompress((Path(__file__).parent / "data" / "evtx" / "system.evtx.gz").read_bytes())
    data = {
        "/plain.txt": b"A" * 5000,
        "/archive.jpg": minidump(["C:\\Windows\\lsass.exe"], []),
        "/not-a-dump.dmp": b"N" * 200,
        "/log": evtx,
    }
    entries = [FileEntry(name, n, "file", len(body)) for n, (name, body) in enumerate(data.items(), 1)]
    part = Partition(0, 0, 15 << 30, "none", "")
    fs = WorkerFs(SimpleNamespace(info=lambda: SimpleNamespace(path=str(source))), part)
    counts = Counter()
    parallel = mode != "serial"
    fail_pool = mode == "resource-retry"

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
        options = {}
        if p.get("scan_feed"):
            if fail_pool:
                from analizator.fsbackend import ScanResourceFailure

                raise ScanResourceFailure("synthetic resource limit")
            channel = SimpleNamespace(read=lambda *_: wrap(None).get())
            options["feed_entries"] = lambda done: feed(channel, None, done)
        else:
            assert not fail_pool or p.get("index_bytes") == 0
            counts["walk"] += 1
        errors = []
        for art in scan_artifacts(SimpleNamespace(read=read, walk=lambda: iter(entries)), p, errors, None,
                                  Tracker(on_progress), **options):
            on_artifact(art)
        return errors

    monkeypatch.setattr(WorkerFs, "_run", worker)
    monkeypatch.setattr(WorkerFs, "detector_plan",
                        lambda _, _det: parallel_digests.Plan(3, 1 << 30) if parallel else None)
    monkeypatch.setattr(commands_fs, "opened", lambda _: nullcontext((fs._img, fs, part)))
    monkeypatch.setattr(commands_fs, "SCAN_DETECTORS", [
        ("detect.signature", "signatures"), ("windows.evtx", "evtx"), ("windows.minidump", "minidump"),
    ])
    monkeypatch.setattr(parallel_digests, "BATCH_ENTRIES", 1)
    monkeypatch.setattr(scan_index, "SAVE_INTERVAL", 0)

    args = ["scan", str(source), "--case", str(path), "--progress", "--json"]
    @contextmanager
    def legacy_job(*args, **kwargs):
        with checkpoint(*args, **kwargs) as job:
            assert not job.state
            position = scan_index.FileCursor()
            position.advance(entries[0])
            job.state = {"done": [], "file_cursor": {"name": "signatures", "cursor": position.mark(),
                                                    "header_routes": ["evtx", "minidump"]}}
            job.publish(job.state)
            yield job

    monkeypatch.setattr(commands_fs, "checkpoint", legacy_job)
    assert main(args) == 0, capsys.readouterr().err
    assert counts["walk"] == (2 if fail_pool else 1)
    assert counts["/archive.jpg"] == counts["/log"] == counts["/not-a-dump.dmp"] == 1
    assert counts["/plain.txt"] == 0
    db = CaseDB(path / "case.db")
    try:
        artifacts = list(db.artifacts())
    finally:
        db.close()
    assert [a["source_path"] for a in artifacts if a["kind"] == "minidump"] == ["/archive.jpg"]
    assert {a["source_path"] for a in artifacts if a["module"] == "windows.evtx"} == {"/log"}


@pytest.mark.parametrize("with_nsrl", [False, True])
def test_fresh_cli_classifies_first_then_dispatches_and_keeps_file_history(tmp_path, monkeypatch, capsys, with_nsrl):
    import hashlib
    import json
    from contextlib import closing

    from analizator.detect.hashlist import HashDB
    from analizator.scan_history_trace import Trace, unpack
    from analizator.worker.tasks.fs import digest_artifacts

    source = tmp_path / "source.raw"
    source.write_bytes(b"fixture")
    case = tmp_path / "case.noindex"
    data = {
        "/archive.jpg": minidump(["C:\\Windows\\lsass.exe"], []),
        "/log": decompress((Path(__file__).parent / "data" / "evtx" / "system.evtx.gz").read_bytes()),
        "/none.txt": b"N" * 8000,
        "/renamed.bin": b"7z\xbc\xaf\x27\x1c" + bytes(58),
    }
    entries = [FileEntry(name, n, "file", len(body)) for n, (name, body) in enumerate(data.items(), 1)]
    part = Partition(0, 0, 15 << 30, "none", "")
    fs = WorkerFs(SimpleNamespace(info=lambda: SimpleNamespace(path=str(source))), part)
    reads = Counter()
    stages = []
    completed_signature = Event()

    def worker(lane, params, *, on_entry=None, on_artifact=None, on_progress=None, files=None, wrap=None, **_):
        if params["op"] == "walk":
            reads["walk"] += 1
            for entry in entries:
                on_entry(entry)
            return []
        if params["op"] == "digests":
            assert with_nsrl and params["digest_classify"] and params["digest_feed"]
            stages.append("hashes")

            def read_digest(path, offset, n):
                reads["hashes", path, offset] += 1
                return data[path][offset:offset + n]

            payload = validate({**params, "size": part.length})
            channel = SimpleNamespace(read=lambda *_: wrap(None).get())
            warnings = []
            for artifact in digest_artifacts(SimpleNamespace(read=read_digest), payload, warnings, ch=channel):
                on_artifact(artifact)
            return warnings
        name, = params["detectors"]
        stages.append(name)
        assert not params.get("scan_header_routes")
        if name != "signatures":
            assert with_nsrl or completed_signature.is_set()
            assert params.get("scan_typed_routes")
        payload = validate({**params, "size": part.length, "progress": True, "scan_history": True})
        channel = SimpleNamespace(read=lambda *_: wrap(None).get())
        trace = Trace(lambda d: lane.file_history_sink(unpack(d, frozenset({name}))))
        errors = []

        def read(path, off, n):
            if off == 0:
                reads[name, path] += 1
            return data[path][off:off + n]

        def progress(update):
            if name == "signatures" and update.get("phase") == "complete":
                completed_signature.set()
            on_progress(update)

        if params.get("scan_catalog"):
            routes = {"catalog_entries": lambda: feed(channel, None, catalog=True)}
        else:
            routes = {"feed_entries": lambda done: feed(channel, None, done)}
        for artifact in scan_artifacts(SimpleNamespace(read=read), payload, errors, None, Tracker(progress),
                                       trace=trace, priority_data=(files or {}).get("scan-priority.bin"), **routes):
            on_artifact(artifact)
        trace.flush()
        return errors

    monkeypatch.setattr(WorkerFs, "_run", worker)
    monkeypatch.setattr(WorkerFs, "detector_plan", lambda _, _det: parallel_digests.Plan(3, 1 << 30))
    monkeypatch.setattr(WorkerFs, "group_plan", lambda _: parallel_digests.Plan(4, 1 << 30))
    monkeypatch.setattr(commands_fs, "opened", lambda _: nullcontext((fs._img, fs, part)))
    monkeypatch.setattr(commands_fs, "SCAN_DETECTORS", [
        ("detect.signature", "signatures"), ("windows.evtx", "evtx"), ("windows.minidump", "minidump"),
    ])
    args = ["scan", str(source), "--case", str(case), "--progress", "--json"]
    if with_nsrl:
        path = tmp_path / "nsrl.db"
        # This EVTX has no extension; it must still be routed in the later pass.
        with closing(HashDB(str(path))) as hdb:
            hdb.import_lines("nsrl", "good", [hashlib.sha256(data["/log"]).hexdigest()])

        monkeypatch.setattr(WorkerFs, "_parallel_plan", lambda _, _det=None: parallel_digests.Plan(3, 1 << 30))
    assert main([*args, *(["--hashdb", str(path)] if with_nsrl else [])]) == 0, capsys.readouterr().err
    assert stages[0] == ("hashes" if with_nsrl else "signatures")
    assert set(stages) == ({"hashes" if with_nsrl else "signatures", "evtx", "minidump"})
    if with_nsrl:
        assert all(reads["hashes", name, 0] == 1 for name in data)
    assert reads["walk"] == 1
    assert reads["evtx", "/log"] > 0 and reads["minidump", "/archive.jpg"] > 0
    assert reads["minidump", "/none.txt"] == reads["evtx", "/none.txt"] == 0
    assert all(reads["signatures", name] == (0 if with_nsrl else 1) for name in data)
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "complete" and report["artifacts"]["evtx"] > 0

    def history(path):
        assert main(["file-history", "--case", str(case), "--path", path]) == 0
        return json.loads(capsys.readouterr().out)["history"]

    untouched, = history("/none.txt")
    assert untouched["file_type"] == "unknown"
    assert {(route["detector"], route["state"]) for route in untouched["routes"]} == (
        {("signatures", "checked"), ("hashes", "checked")} if with_nsrl else {("signatures", "checked")})
    archive, = history("/renamed.bin")
    assert archive["file_type"] == "7z"
    assert {(route["detector"], route["state"]) for route in archive["routes"]} == (
        {("signatures", "checked"), ("hashes", "checked")} if with_nsrl else {("signatures", "checked")})
    named, = history("/archive.jpg")
    assert named["file_type"] == "minidump"
    assert {route["detector"] for route in named["routes"]} == (
        {"hashes", "signatures", "minidump"} if with_nsrl else {"signatures", "minidump"})
    renamed, = history("/log")
    assert renamed["file_type"] == "evtx"
    assert ("evtx", "checked") in {(route["detector"], route["state"]) for route in renamed["routes"]}

    reads.clear()
    stages.clear()
    assert main([*args, "--no-signatures", "--no-minidump"]) == 0
    capsys.readouterr()
    assert stages == ["evtx"] and reads["walk"] == 0
    previous_and_current = history("/log")
    assert len(previous_and_current) == 2
    assert {route["detector"] for route in previous_and_current[0]["routes"]} == {"evtx"}


@pytest.mark.parametrize("interrupt", [False, True])
def test_engines_share_reads_before_last_digest_and_defer_known(tmp_path, monkeypatch, capsys, interrupt):
    import hashlib
    import json
    from contextlib import closing

    from analizator.detect import clamav_lib
    from analizator.detect.hashlist import HashDB
    from analizator.file_scan_history import content_identity
    from analizator.ipc.messages import ReadRequest
    from analizator.plugins.standard import clamav_scan
    from analizator.plugins.standard.yara_scan import RULES_FILE
    from analizator.worker.bootstrap import TMP_ENV
    from analizator.worker.tasks.fs import digest_artifacts

    pytest.importorskip("yara_x")
    source = tmp_path / "source.raw"
    source.write_bytes(b"fixture")
    rules = tmp_path / "test.yar"
    rules.write_text('rule fixture { strings: $a = "example" condition: $a }')
    bodies = {f"/{n}": f"example {n}".encode() for n in range(5)}
    entries = [FileEntry(path, n, "file", len(body)) for n, (path, body) in enumerate(bodies.items(), 1)]
    db = tmp_path / "nsrl.db"
    with closing(HashDB(str(db))) as hashes:
        hashes.import_lines("nsrl", "good", [hashlib.sha256(bodies["/1"]).hexdigest()])
    part = Partition(0, 0, 15 << 30, "none", "")
    fs = WorkerFs(SimpleNamespace(info=lambda: SimpleNamespace(path=str(source))), part)
    started = {"clamav": Event(), "yara": Event()}
    reads = {"clamav": [], "yara": []}
    physical = Counter()
    hashed = []
    image = b"".join(bodies.values())

    def fetch(req):
        physical[req.offset] += 1
        return image[req.offset:req.offset + req.length]

    def worker(lane, params, *, on_entry=None, on_artifact=None, on_progress=None, files=None, wrap=None, **_):
        if params["op"] == "walk":
            for entry in entries:
                on_entry(entry)
            return []
        handler = wrap(fetch)
        channel = SimpleNamespace(read=lambda *_: handler.get())
        warnings = []

        def read(path, offset, n):
            if params["op"] == "digests":
                hashed.append(path)
                if interrupt and path == "/0":
                    raise OSError("synthetic hash read failure")
                if path == "/4":
                    assert all(event.wait(5) for event in started.values()), "engine waited for all hashes"
                    if interrupt and hashed.count(path) == 1:
                        raise KeyboardInterrupt
            else:
                name, = params["detectors"]
                reads[name].append(path)
                started[name].set()
            return handler(ReadRequest(1, int(path[1:]) * 9 + offset, n))

        if params["op"] == "digests":
            payload = validate({**params, "size": part.length})
            results = digest_artifacts(SimpleNamespace(read=read), payload, warnings, ch=channel)
        else:
            assert params["scan_feed"]
            options = {}
            if params["detectors"] == ["clamav"]:
                assert lane.digest_cache is not None
                params = {**params, "scan_cached_sha256": True}

                def lookup(entry):
                    with lane.digest_cache.open() as get:
                        value = get(content_identity(entry))
                    if interrupt and entry.path == "/0":
                        assert value is None
                    else:
                        assert value == hashlib.sha256(bodies[entry.path]).hexdigest()
                    return value

                options["cached_sha256"] = lookup
            payload = validate({**params, "size": part.length, "progress": True})
            results = scan_artifacts(SimpleNamespace(read=read), payload, warnings, files.get(RULES_FILE),
                                     Tracker(on_progress), feed_entries=lambda done: feed(channel, None, done), **options)
        for art in results:
            on_artifact(art)
        return warnings

    plan = parallel_digests.Plan(2, 1 << 30)
    monkeypatch.setattr(WorkerFs, "_run", worker)
    monkeypatch.setattr(WorkerFs, "pipeline_plan", lambda _, names: (dict.fromkeys(["groups", *names], plan), 8192))
    monkeypatch.setattr(WorkerFs, "mixed_plan", lambda *_: {})
    monkeypatch.setenv(TMP_ENV, str(tmp_path))
    signatures = tmp_path / "clam"
    signatures.mkdir()
    config = {"lib": str(source), "db": str(signatures)}
    monkeypatch.setattr(commands_fs, "_clamav", lambda *_: (config, {"dir": str(signatures)}))
    monkeypatch.setattr(clamav_scan, "read_dirs", lambda *_: ())

    def scan(data, name):
        assert data == bodies["/" + name]
        return "Test.Fixture"

    monkeypatch.setattr(clamav_lib, "Engine", lambda *_: SimpleNamespace(
        version="test", signatures=1, scan=scan, close=lambda: None))
    monkeypatch.setattr(WorkerFs, "detector_plan", lambda *_: plan)
    monkeypatch.setattr(commands_fs, "opened", lambda _: nullcontext((fs._img, fs, part)))
    monkeypatch.setattr(commands_fs, "SCAN_DETECTORS", [("detect.signature", "signatures")])
    monkeypatch.setattr(parallel_digests, "BATCH_ENTRIES", 1)
    args = ["scan", str(source), "--case", str(tmp_path / "case.noindex"), "--hashdb", str(db),
            "--yara", str(rules), "--clamav", str(signatures), "--progress", "--json"]
    if interrupt:
        monkeypatch.setattr(WorkerFs, "_parallel_plan", lambda *_: plan)
        monkeypatch.setattr(scan_index, "SAVE_INTERVAL", 0)
        with pytest.raises(KeyboardInterrupt):
            main(args)
        assert fs.feed_cache is None
        capsys.readouterr()
    assert main(args) == 0, capsys.readouterr().err
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == ("partial" if interrupt else "complete")
    counts = report["artifacts"]
    for engine in started:
        assert reads[engine][-1] == "/1" and set(reads[engine]) == set(bodies)
        assert counts[engine] == len(entries)
    # Both engines reused the digest bytes, including in the deferred pass.
    if interrupt:
        assert hashed.count("/0") == 1 and hashed.count("/4") == 2
    else:
        assert physical == {i * 9: 1 for i in range(len(entries))}
    assert fs.feed_cache is None
