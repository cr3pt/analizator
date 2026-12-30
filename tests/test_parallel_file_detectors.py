"""Preserve detector coverage through bounded file dispatch; exercise native worker wiring."""
import gzip
import hashlib
import json
import os
from contextlib import closing
from pathlib import Path

import pytest

from analizator import commands_fs, parallel_digests
from analizator.casedb import CaseDB
from analizator.cli import main
from analizator.contracts.types import Artifact, FileEntry
from analizator.detect.hashlist import HashDB
from analizator.fsbackend import WorkerFs
from analizator.imageio.ewf_writer import EwfWriter
from analizator.scan_resources import available_memory
from analizator.worker.digest_batch import pack, unpack
from analizator.worker.tasks.fs import TaskParamsError, validate

MARKER = b"place,user,password"
KNOWN_SHA = "02a2a6af2f1ecf4720d7d49d640f0d0a269a7ec733e41973bdd34f09dad0e252"


def test_file_batches_keep_coverage_metadata_and_allow_multiple_hits(monkeypatch):
    entries = [FileEntry(f"/f{i}", i, "file", i, i != 3) for i in range(40)]
    assert unpack(pack(entries, None), None) == entries
    monkeypatch.setattr(parallel_digests, "BATCH_ENTRIES", 3)
    received, reports = [], []

    def walk(take):
        for entry in entries:
            take(entry)
        return []

    def scan(get, take, ack):
        while batch := get():
            for e in unpack(batch, None):
                for _ in range(2):
                    take(Artifact("detect.yara", "yara_match", e.path))
            ack({"warnings": [], "overflow": False})
        return []

    assert parallel_digests.run_ordered(workers=3, max_size=None, module="detect.yara", step="yara",
                                        walk=walk, engine=scan, sink=received.append, progress=reports.append) == []
    assert [a.source_path for a in received] == [e.path for e in entries for _ in range(2)]
    assert reports[0]["process_slots"] == 3 and reports[0]["steps"] == ["yara"]
    assert reports[-1]["files"] == len(entries)


def test_scan_feed_not_available_for_global_detectors_or_worker_side_priority():
    params = {"op": "scan", "size": 20, "detectors": ["yara"], "scan_feed": True}
    assert validate(params)["scan_feed"] is True
    assert validate({**params, "detectors": ["evtx"]})["scan_feed"] is True
    for extra in ({"detectors": ["usnjrnl"]}, {"detectors": ["ransomware"]}, {"detectors": ["yara", "evtx"]},
                  {"priority_phase": "recognized"}, {"op": "walk"}):
        with pytest.raises(TaskParamsError):
            validate({**params, **extra})


@pytest.mark.parametrize("detector", ["yara", "clamav", "signatures"])
def test_parallel_detector_resume_validates_ordered_batches(tmp_path, monkeypatch, capsys, detector):
    """Real CLI and file-feed scheduling with synthetic reads and, for ClamAV, a mock library."""
    from contextlib import nullcontext
    from types import SimpleNamespace

    from analizator.contracts.types import Partition
    from analizator.plugins.standard.yara_scan import RULES_FILE
    from analizator.scan_resume import Checkpoint
    from analizator.worker.bootstrap import TMP_ENV
    from analizator.worker.digest_batch import feed
    from analizator.worker.tasks import scan_index
    from analizator.worker.tasks.fs_progress import Tracker
    from analizator.worker.tasks.fs_scan import scan_artifacts

    if detector == "yara":
        pytest.importorskip("yara_x")
    image = tmp_path / "source.raw"
    content = b"%PDF-1.6" if detector == "signatures" else MARKER
    image.write_bytes(content)
    case = tmp_path / "case.noindex"
    rules = tmp_path / "fixture.yar"
    rules.write_text('rule fixture { strings: $text = "place,user,password" condition: $text }', encoding="utf-8")
    if detector == "clamav":
        from analizator.detect import clamav_lib

        db = tmp_path / "signatures"
        db.mkdir()
        spec = str(db)
        monkeypatch.setenv(TMP_ENV, str(tmp_path))
        monkeypatch.setattr(commands_fs, "_clamav", lambda *_: (
            {"lib": str(tmp_path / "test.dylib"), "db": spec}, {"dir": spec}))
        monkeypatch.setattr(clamav_lib, "Engine", lambda *args: SimpleNamespace(
            version="mock", signatures=1, scan=lambda data, name: "Test" if data == MARKER else None,
            close=lambda: None))
    else:
        spec = str(rules)
    entries = [FileEntry(f"/{i}.txt", i, "file", len(content)) for i in range(12)]
    reads = []
    part = Partition(0, 0, len(content), "none", "")
    fs = WorkerFs(None, part)

    def read(path, offset, length):
        reads.append(path)
        return content[offset:offset + length]

    def worker(lane, params, *, on_entry=None, on_artifact=None, on_progress=None, files=None, wrap=None, **_):
        lane.fs_type = "mock"
        if params["op"] == "walk":
            for entry in entries:
                on_entry(entry)
            return []
        assert params["scan_feed"]
        ch = SimpleNamespace(read=lambda *_: wrap(None).get())
        target = SimpleNamespace(read=read)
        errors = []
        for art in scan_artifacts(target, params, errors, files.get(RULES_FILE), Tracker(on_progress),
                                  feed_entries=lambda done: feed(ch, None, done)):
            on_artifact(art)
        return errors

    monkeypatch.setattr(WorkerFs, "_run", worker)
    monkeypatch.setattr(WorkerFs, "detector_plan", lambda _, _det: parallel_digests.Plan(3, 1 << 30))
    monkeypatch.setattr(commands_fs, "opened", lambda _: nullcontext((None, fs, part)))
    monkeypatch.setattr(commands_fs, "SCAN_DETECTORS",
                        [("detect.signature", "signatures")] if detector == "signatures" else [])
    monkeypatch.setattr(parallel_digests, "BATCH_ENTRIES", 2)
    monkeypatch.setattr(scan_index, "SAVE_INTERVAL", 0)
    original = Checkpoint.publish

    def stop_after_commit(job, state=None, **kwargs):
        original(job, state, **kwargs)
        if state and "file_cursor" in state:
            assert state["file_cursor"]["cursor"][0] == 2
            raise KeyboardInterrupt

    args = ["scan", str(image), "--case", str(case), "--progress", "--json"]
    if detector != "signatures":
        args += [f"--{detector}", spec]
    with monkeypatch.context() as interrupted:
        interrupted.setattr(Checkpoint, "publish", stop_after_commit)
        with pytest.raises(KeyboardInterrupt):
            main(args)
    with closing(CaseDB(str(case / "case.db"), readonly=True)) as db:
        assert [art["source_path"] for art in db.artifacts()] == [e.path for e in entries[:2]]

    capsys.readouterr()
    reads.clear()
    monkeypatch.setattr(WorkerFs, "detector_plan", lambda _, _det: parallel_digests.Plan(4, 1 << 30))
    assert main(args) == 0
    captured = capsys.readouterr()
    assert f"Resuming disk scan at {detector}, file 2" in captured.err
    result = json.loads(captured.out)
    assert result["artifacts"] == {detector: len(entries)}
    if detector == "yara":
        assert result["yara_coverage"]["files_scanned"] == len(entries)
        assert result["yara_coverage"]["rule_matches"] == len(entries)
    assert sorted(reads) == sorted(e.path for e in entries[2:])
    with closing(CaseDB(str(case / "case.db"), readonly=True)) as db:
        rows = list(db.artifacts())
        assert [art["source_path"] for art in rows] == [e.path for e in entries]
        if detector == "signatures":
            from analizator.plugins.standard.signatures import scan_signatures

            expected = list(scan_signatures(SimpleNamespace(read=read), iter(entries)))
            assert all(a["data"]["scan_origin"]["partition"] == part.index for a in rows)
            sources = {a["data"]["scan_source"] for a in rows}
            assert len(sources) == 1 and len(next(iter(sources))) == 64
            assert [(a["module"], a["kind"], a["source_path"],
                     {key: value for key, value in a["data"].items() if key not in ("scan_origin", "scan_source")})
                    for a in rows] == [(a.module, a.kind, a.source_path, a.data) for a in expected]


@pytest.mark.integration
@pytest.mark.skipif(os.environ.get("ANALIZATOR_TEST_PARALLEL_DETECTORS") != "1", reason="needs native worker CI")
@pytest.mark.parametrize("detector", ["yara", "clamav", "both"])
def test_preliminary_file_detectors_serial_equal_parallel(detector, noindex_dir, monkeypatch, capsys):
    pytest.importorskip("pytsk3")
    pytest.importorskip("pyewf")
    media = gzip.decompress((Path(__file__).parent / "data/ntfs.raw.gz").read_bytes())
    image = noindex_dir / "fixture.E01"
    writer = EwfWriter(str(image), len(media))
    writer.write(media)
    writer.finish(hashlib.md5(media, usedforsecurity=False).hexdigest(),
                  hashlib.sha1(media, usedforsecurity=False).hexdigest())
    source_sha = hashlib.sha256(image.read_bytes()).digest()

    db = noindex_dir / "nsrl.db"
    with closing(HashDB(str(db))) as hashes:
        hashes.import_lines("synthetic-nsrl", "good", [KNOWN_SHA])
    args = ["scan", str(image), "--preliminary", "--hashdb", str(db), "--progress", "--json"]
    if detector in ("yara", "both"):
        pytest.importorskip("yara_x")
        rules = noindex_dir / "fixture.yar"
        rules.write_text('rule fixture { strings: $text = "place,user,password" condition: $text }', encoding="utf-8")
        args += ["--yara", str(rules)]
    if detector in ("clamav", "both"):
        lib = os.environ.get("ANALIZATOR_TEST_CLAMAV_LIB")
        if not lib:
            pytest.fail("native detector comparison needs the CI ClamAV library")
        sigs = noindex_dir / "clam"
        sigs.mkdir()
        (sigs / "fixture.ndb").write_text(f"Test.AnalizatorMarker:0:*:{MARKER.hex()}\n", encoding="ascii")
        cfg = {"lib": lib, "db": str(sigs), "max_size": 100 << 20}
        # Only the test fixture's library/signature selection is substituted.
        # The real native library, private RAM workspace and sandbox still run.
        monkeypatch.setattr(commands_fs, "_clamav", lambda *_: (cfg, {"dir": str(sigs)}))
        args += ["--clamav", str(sigs)]

    structural = [("detect.signature", "signatures"), ("windows.mft", "mft")] if detector == "both" else []
    monkeypatch.setattr(commands_fs, "SCAN_DETECTORS", structural)
    monkeypatch.setattr(parallel_digests, "BATCH_ENTRIES", 4)
    baseline = None
    size = min(2 << 30, available_memory() * 4 // 5 // 3 - (16 << 20))
    assert size >= 256 << 20
    for parallel in (False, True):
        # The CI runner has fewer cores than the production threshold.
        config = parallel_digests.Plan(3, size) if parallel else None
        monkeypatch.setattr(WorkerFs, "detector_plan", lambda _, _det, selected=config: selected)
        common = {"signatures": parallel_digests.Plan(2, 768 << 20), "groups": parallel_digests.Plan(1, 768 << 20)}
        monkeypatch.setattr(WorkerFs, "mixed_plan", lambda _, n, engines, selected=common if parallel else {}:
                            selected if n == 1 and tuple(engines) == ("signatures",) else {})
        case = noindex_dir / f"{detector}-{int(parallel)}.noindex"
        rc = main([*args, "--case", str(case)])
        output = capsys.readouterr()
        assert rc == 0, output.err
        summary = json.loads(output.out)
        active = ("clamav", "yara") if detector == "both" else (detector,)
        assert summary["known_files"] == 1 and all(summary["artifacts"][name] == 2 for name in active)
        if detector == "both":
            assert summary["artifacts"]["mft"] > 0
        # The NTFS fixture stores this short file resident in the MFT. Both
        # views should match: one in the unknown phase, one in the NSRL phase.
        with closing(CaseDB(str(case / "case.db"), readonly=True)) as case_db:
            for name in active:
                matches = [a["source_path"] for a in case_db.artifacts() if a["module"] == f"detect.{name}"]
                assert matches == ["/$MFT", "/passwords.txt"]
        message = ("SIGNATURES: priority scan with 2 workers" if detector == "both"
                   else f"{detector.upper()}: scanning with 3 workers")
        assert (message in output.err) == parallel
        if baseline is not None:
            assert summary == baseline
        baseline = summary
    assert hashlib.sha256(image.read_bytes()).digest() == source_sha


def test_mixed_signatures_and_structural_lane_overlap_and_publish_in_order(monkeypatch):
    from threading import Barrier, Lock

    from analizator.contracts.types import Partition

    fs = WorkerFs(None, Partition(0, 0, 15 << 30, "none", ""))
    rendezvous = Barrier(2, timeout=3)
    seen, visited, previews = [], [], []

    def scan_signatures(_fs, engine, conf, sink, yara, clam, progress, priority, *, preview, **kwargs):
        assert (engine, conf.workers, yara, clam) == ("signatures", 4, None, None)
        assert isinstance(kwargs["read_lock"], Lock)
        rendezvous.wait()
        art = Artifact("detect.signature", "extension_mismatch", "/a")
        sink(preview(art))
        progress({"phase": "complete", "name": "signatures", "warnings": []})
        return []

    def structural(_fs, names, sink, *, on_progress, read_lock, **_):
        assert names == ["mft"]
        assert isinstance(read_lock, Lock)
        rendezvous.wait()
        sink(Artifact("windows.mft", "record", "/b"))
        on_progress({"phase": "complete", "name": "mft", "warnings": []})
        return []

    def preview(art):
        previews.append(art.source_path)
        return art

    monkeypatch.setattr(WorkerFs, "scan_parallel", scan_signatures)
    monkeypatch.setattr(WorkerFs, "scan", structural)
    fs.scan_mixed([["mft"]], {"signatures": parallel_digests.Plan(4, 1 << 30),
                            "groups": parallel_digests.Plan(1, 1 << 30)},
                  lambda art: seen.append(art.source_path),
                  lambda: lambda msg: visited.append(msg["name"]), lambda _: None,
                  None, None, None, preview=preview)
    assert seen == ["/a", "/b"] and visited == ["signatures", "mft"]
    assert sorted(previews) == ["/a", "/b"]


@pytest.mark.parametrize("parallel", [False, True])
def test_cli_finishes_signatures_before_independent_detectors(tmp_path, monkeypatch, capsys, parallel):
    from contextlib import nullcontext

    from analizator.contracts.types import Partition
    from analizator.plugins.standard.yara_scan import Coverage

    image = tmp_path / "fake.dd"
    image.write_bytes(b"fixture")
    part = Partition(0, 0, 15 << 30, "none", "")
    fs = WorkerFs(None, part)
    seen = []

    def scan_signatures(_fs, detector, config, sink, rules, clam, progress, priority, **options):
        assert parallel and not seen and detector == "signatures"
        assert not rules and not clam and priority is None and not options.get("header_routes")
        seen.append("signatures")
        progress({"phase": "complete", "name": "signatures", "warnings": []})
        return []

    def scan_serial(_fs, detectors, sink, rules, clam, on_progress, cursor, **options):
        assert not parallel and not seen and detectors == ["signatures"]
        seen.append("signatures")
        on_progress({"phase": "complete", "name": "signatures", "warnings": []})
        return []

    def scan_later(_fs, groups, config, sink, begin, on_result, yara, clam, priority, **options):
        assert seen == ["signatures"]
        assert groups == [["browsers"], ["mft", "logfile"]]
        assert yara and not clam and priority is None
        assert set(config) == {"groups", "yara"}
        for name in ("browsers", "mft", "logfile", "yara"):
            metadata = {"yara_coverage": Coverage().summary()} if name == "yara" else {}
            begin()({"phase": "complete", "name": name, "warnings": [], **metadata})
            seen.append(name)

    def mixed_plan(_, n, engines):
        assert seen == ["signatures"] and n == 2 and engines == ["yara"]
        return {"yara": parallel_digests.Plan(12, 1 << 30), "groups": parallel_digests.Plan(2, 1 << 30)}

    monkeypatch.setattr(commands_fs, "opened", lambda _: nullcontext((None, fs, part)))
    monkeypatch.setattr(commands_fs, "_yara", lambda _: (b"rules", "a" * 64, 1, "test"))
    monkeypatch.setattr(commands_fs, "SCAN_DETECTORS", [
        ("detect.signature", "signatures"), ("windows.mft", "mft"), ("windows.logfile", "logfile"),
        ("browsers", "browsers"),
    ])
    monkeypatch.setattr(WorkerFs, "scan", scan_serial)
    monkeypatch.setattr(WorkerFs, "scan_mixed", scan_later)
    monkeypatch.setattr(WorkerFs, "scan_parallel", scan_signatures)
    monkeypatch.setattr(WorkerFs, "mixed_plan", mixed_plan)
    monkeypatch.setattr(WorkerFs, "detector_plan", lambda *_: parallel_digests.Plan(14, 1 << 30) if parallel else None)
    monkeypatch.setattr(WorkerFs, "group_plan", lambda _: None)
    assert main(["scan", str(image), "--case", str(tmp_path / "case.noindex"), "--yara", "test", "--progress"]) == 0
    assert seen == ["signatures", "browsers", "mft", "logfile", "yara"]
    err = capsys.readouterr().err
    assert ("SIGNATURES: priority scan with 14 workers" in err) == parallel


@pytest.mark.parametrize(("cpus", "slots"), [(1, 1), (2, 1), (6, 4), (12, 9), (18, 14), (33, 26)])
def test_device_budget_leaves_twenty_percent_of_logical_cpus(cpus, slots):
    pd = parallel_digests
    gib = 1 << 30
    assert pd.cpu_budget(cpus) == slots
    selected = pd.choose(15 * gib, cpus, 64 * gib, 6 * gib, min_workers=2)
    if slots == 1:
        assert selected is None  # caller uses the single-worker path
    else:
        assert selected is not None and selected.workers == slots
        assert slots * (selected.lane_bytes + pd.LANE_RESERVE) + pd.HOST_RESERVE <= 64 * gib * 4 // 5
    assert not pd.together(15 * gib, cpus, 64 * gib, 6 * gib, 6 * gib, 40, ("signatures",))


def test_device_budget_obeys_available_memory():
    pd = parallel_digests
    gib = 1 << 30
    reduced = pd.choose(15 * gib, 18, 4 * gib, 6 * gib, min_workers=2)
    assert reduced is not None and reduced.workers < pd.cpu_budget(18)
    assert reduced.workers * (reduced.lane_bytes + pd.LANE_RESERVE) + pd.HOST_RESERVE <= 4 * gib * 4 // 5
    assert not pd.choose(15 * gib, 18, gib, 6 * gib, min_workers=2)


def test_evtx_files_run_in_one_pool_and_checkpoint_resumes_without_replaying(tmp_path, monkeypatch, capsys):
    import gzip
    from contextlib import nullcontext
    from pathlib import Path
    from threading import Barrier, Lock
    from types import SimpleNamespace

    from analizator.contracts.types import Partition
    from analizator.plugins.standard.windows_evtx import scan_evtx
    from analizator.scan_resume import Checkpoint
    from analizator.worker.digest_batch import feed
    from analizator.worker.tasks import scan_index
    from analizator.worker.tasks.fs_progress import Tracker
    from analizator.worker.tasks.fs_scan import scan_artifacts

    data = {f"/{name}.evtx": gzip.decompress((Path(__file__).parent / "data" / "evtx"
                                               / f"{name}.evtx.gz").read_bytes())
            for name in ("security", "system")}
    entries = [FileEntry("/ignore.txt", 0, "file", 100), FileEntry("/folder", 3, "dir", 0),
               *(FileEntry(path, i, "file", len(raw)) for i, (path, raw) in enumerate(data.items(), 1))]
    image = tmp_path / "source.raw"
    image.write_bytes(b"fixture")
    case = tmp_path / "case.noindex"
    part = Partition(0, 0, 15 << 30, "none", "")
    fs = WorkerFs(None, part)
    first_reads = set()
    lock = Lock()
    overlap = Barrier(2, timeout=4)
    check_overlap = True

    def read(path, offset, length):
        with lock:
            first = path not in first_reads
            first_reads.add(path)
        if first and check_overlap:
            overlap.wait()
        return data[path][offset:offset + length]

    def worker(lane, params, *, on_entry=None, on_artifact=None, on_progress=None, files=None, wrap=None, **_):
        params = validate({"size": part.length, "progress": True, **params})
        lane.fs_type = "ntfs"
        if params["op"] == "walk":
            for entry in entries:
                on_entry(entry)
            return []
        target = SimpleNamespace(read=read, walk=lambda: iter(entries))
        error_list = []
        options = {}
        if params.get("scan_feed"):
            ch = SimpleNamespace(read=lambda *_: wrap(None).get())
            options["feed_entries"] = lambda done: feed(ch, None, done)
        for art in scan_artifacts(target, params, error_list, tracker=Tracker(on_progress), **options):
            on_artifact(art)
        return error_list

    monkeypatch.setattr(WorkerFs, "_run", worker)
    monkeypatch.setattr(WorkerFs, "detector_plan", lambda _, _det: parallel_digests.Plan(3, 1 << 30))
    monkeypatch.setattr(commands_fs, "opened", lambda _: nullcontext((None, fs, part)))
    monkeypatch.setattr(commands_fs, "SCAN_DETECTORS", [("windows.evtx", "evtx")])
    monkeypatch.setattr(scan_index, "SAVE_INTERVAL", 0)
    original = Checkpoint.publish

    def stop_after_commit(job, state=None, **kwargs):
        original(job, state, **kwargs)
        if state and "file_cursor" in state:
            assert state["file_cursor"]["name"] == "evtx"
            assert state["file_cursor"]["cursor"][0] == 1
            raise KeyboardInterrupt

    args = ["scan", str(image), "--case", str(case), "--progress", "--json"]
    with monkeypatch.context() as interrupted:
        interrupted.setattr(Checkpoint, "publish", stop_after_commit)
        with pytest.raises(KeyboardInterrupt):
            main(args)
    check_overlap = False
    assert first_reads == set(data)
    expected = list(scan_evtx(SimpleNamespace(read=read), iter(entries), []))
    assert {art.source_path for art in expected} == set(data)
    with closing(CaseDB(str(case / "case.db"), readonly=True)) as db:
        assert {art["source_path"] for art in db.artifacts()} == {"/security.evtx"}

    first_reads.clear()
    capsys.readouterr()
    monkeypatch.setattr(WorkerFs, "detector_plan", lambda *_: None)
    assert main(args) == 0
    captured = capsys.readouterr()
    assert "Resuming disk scan at evtx, file 1" in captured.err
    assert first_reads == {"/system.evtx"}
    with closing(CaseDB(str(case / "case.db"), readonly=True)) as db:
        rows = sorted(db.artifacts(), key=lambda row: row["id"])
    assert [(a["source_path"], a["timestamp_ns"], a["data"]["record_id"]) for a in rows] == [
        (a.source_path, a.timestamp_ns, a.data["record_id"]) for a in expected
    ]



def test_sparse_walk_counts_examined_paths_without_starting_parser_workers():
    reports = []
    visited = 0

    def unused(*_):
        pytest.fail("no candidate files, no parser should start")

    def walk(_route):
        nonlocal visited
        visited = 250000
        return []

    assert parallel_digests.run_ordered(workers=8, max_size=None, walk=walk, engine=unused,
                                        sink=unused, progress=reports.append, step="evtx",
                                        stream_results=True, discovery=lambda: (visited, 0)) == []
    assert reports[-1] == {"phase": "discovery", "name": "evtx", "walked": 250000,
                           "candidates": 0, "enumerating": False}



def test_tail_pool_reuses_slots_while_structural_stage_is_still_running(monkeypatch):
    from threading import Event

    from analizator.contracts.types import Partition

    fs = WorkerFs(None, Partition(0, 0, 15 << 30, "none", ""))
    structural_started, yara_started = Event(), Event()
    published = []
    pd = parallel_digests
    first = {"signatures": pd.Plan(3, 1 << 30), "groups": pd.Plan(1, 1 << 30)}

    def pool(_fs, name, plan, sink, rules, clam, progress, priority, **options):
        if name == "signatures":
            assert plan.workers == 3 and not rules
            assert structural_started.wait(3)
        else:
            assert name == "yara" and plan.workers == 3 and rules == b"rules"
            assert structural_started.is_set()
            yara_started.set()
        progress({"phase": "complete", "name": name, "warnings": []})
        return []

    def structural(_fs, names, sink, *, on_progress, read_lock, **options):
        assert names == ["pagefile"]
        structural_started.set()
        assert yara_started.wait(3)
        on_progress({"phase": "complete", "name": "pagefile", "warnings": []})
        return []

    monkeypatch.setattr(WorkerFs, "scan_parallel", pool)
    monkeypatch.setattr(WorkerFs, "scan", structural)
    deferred = fs.deferred_tail_plans(first, ["clamav", "yara"])
    assert set(deferred) == {"yara"}  # ClamAV cannot fit; do not leave YARA waiting.
    fs.scan_mixed([["pagefile"]], first, lambda _: None,
                  lambda: lambda msg: published.append(msg["name"]), lambda _: None,
                  b"rules", None, None, deferred=deferred)
    assert published == ["signatures", "pagefile", "yara"]


@pytest.mark.parametrize("free_gib", [10, 14, 24, 28, 36])
def test_clamav_shares_memory_with_image_and_yara(monkeypatch, free_gib):
    from analizator import scan_ram
    from analizator.contracts.types import Partition

    size = 15_430_000_000
    available = free_gib << 30
    fs = WorkerFs(None, Partition(0, 0, size, "none", ""))
    monkeypatch.setattr(fs, "_eligible_parallel_source", lambda: True)
    monkeypatch.setattr(os, "process_cpu_count", lambda: 18)
    reserve = fs.engine_reserve(True)
    image = scan_ram.plan(size, available, 18, engine_reserve=reserve)
    charge = image.reservation(available, reserve)
    remaining = available - (charge * 5 + 3) // 4
    monkeypatch.setattr(parallel_digests, "available_memory", lambda: remaining)
    if free_gib == 36:
        assert image.capacity == size
    assert fs.detector_plan("clamav").workers >= (3 if free_gib >= 14 else 2)
    for count in (0, 10):
        pools = fs.mixed_plan(count, ["clamav", "yara"])
        if count and free_gib == 10:
            assert not pools
            continue
        assert pools["clamav"].workers >= (3 if free_gib >= 24 or (not count and free_gib >= 14) else 2)
        assert pools["yara"].workers >= 2
        assert sum(plan.workers for plan in pools.values()) <= parallel_digests.cpu_budget(18)
        cost = sum(fs._scan_cost(name, plan)[1] for name, plan in pools.items())
        assert cost + charge + parallel_digests.HOST_RESERVE <= available * 4 // 5


def test_small_engine_pools_and_serial_fallback(monkeypatch):
    from analizator.contracts.types import Partition

    fs = WorkerFs(None, Partition(0, 0, 15 << 30, "none", ""))
    monkeypatch.setattr(fs, "_eligible_parallel_source", lambda: True)
    monkeypatch.setattr(os, "process_cpu_count", lambda: 18)
    monkeypatch.setattr(parallel_digests, "available_memory", lambda: 9 << 30)
    assert fs.detector_plan("clamav").workers == 2
    monkeypatch.setattr(parallel_digests, "available_memory", lambda: 3 << 30)
    assert fs.detector_plan("clamav") is None
    assert fs.detector_plan("yara").workers == 2
    plan = parallel_digests.Plan(16, 1 << 30)
    assert fs._group_share(["tcc"], plan, 0) == plan
