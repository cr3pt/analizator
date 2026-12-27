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

    def scan(get, take):
        while batch := get():
            for e in unpack(batch, None):
                for _ in range(2):
                    take(Artifact("detect.yara", "yara_match", e.path))
        return []

    assert parallel_digests.run_ordered(workers=3, max_size=None, module="detect.yara", step="yara",
                                        walk=walk, digest=scan, sink=received.append, progress=reports.append) == []
    assert [a.source_path for a in received] == [e.path for e in entries for _ in range(2)]
    assert reports[-1]["files"] == len(entries)


def test_scan_feed_not_available_for_global_detectors_or_worker_side_priority():
    params = {"op": "scan", "size": 20, "detectors": ["yara"], "scan_feed": True}
    assert validate(params)["scan_feed"] is True
    for extra in ({"detectors": ["evtx"]}, {"detectors": ["yara", "evtx"]},
                  {"priority_phase": "recognized"}, {"op": "walk"}):
        with pytest.raises(TaskParamsError):
            validate({**params, **extra})


@pytest.mark.parametrize("detector", ["yara", "clamav"])
def test_parallel_detector_resume_validates_ordered_batches(tmp_path, monkeypatch, capsys, detector):
    """Real CLI and file-feed scheduling with synthetic reads and, for ClamAV, a mock library."""
    from contextlib import nullcontext
    from types import SimpleNamespace

    from analizator.contracts.types import Partition
    from analizator.detect.yara_scan import RULES_FILE
    from analizator.scan_resume import Checkpoint
    from analizator.worker.bootstrap import TMP_ENV
    from analizator.worker.digest_batch import feed
    from analizator.worker.tasks import scan_index
    from analizator.worker.tasks.fs_progress import Tracker
    from analizator.worker.tasks.fs_scan import scan_artifacts

    if detector == "yara":
        pytest.importorskip("yara_x")
    image = tmp_path / "source.raw"
    image.write_bytes(MARKER)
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
    entries = [FileEntry(f"/{i}.txt", i, "file", len(MARKER)) for i in range(12)]
    reads = []
    part = Partition(0, 0, len(MARKER), "none", "")
    fs = WorkerFs(None, part)

    def read(path, offset, length):
        reads.append(path)
        return MARKER[offset:offset + length]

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
    monkeypatch.setattr(commands_fs, "SCAN_DETECTORS", [])
    monkeypatch.setattr(parallel_digests, "BATCH_ENTRIES", 2)
    monkeypatch.setattr(scan_index, "SAVE_INTERVAL", 0)
    original = Checkpoint.publish

    def stop_after_commit(job, state=None, **kwargs):
        original(job, state, **kwargs)
        if state and "file_cursor" in state:
            assert state["file_cursor"]["cursor"][0] == 2
            raise KeyboardInterrupt

    args = ["scan", str(image), "--case", str(case), f"--{detector}", spec, "--progress", "--json"]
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
        assert [art["source_path"] for art in db.artifacts()] == [e.path for e in entries]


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
        common = dict.fromkeys(("groups", "clamav", "yara"), parallel_digests.Plan(2, 768 << 20))
        monkeypatch.setattr(WorkerFs, "mixed_plan", lambda _, n, engines, selected=common if parallel else {}:
                            selected if n == 2 and len(engines) == 2 else {})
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
        message = ("scanning structural detectors, ClamAV and YARA together" if detector == "both"
                   else f"{detector.upper()}: scanning with 3 workers")
        assert (message in output.err) == parallel
        if baseline is not None:
            assert summary == baseline
        baseline = summary
    assert hashlib.sha256(image.read_bytes()).digest() == source_sha
