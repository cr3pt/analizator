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
