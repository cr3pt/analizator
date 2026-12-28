"""NSRL changes scan order, not coverage. Use benign fixtures and the real CLI/checkpoints."""
import hashlib
import json
from contextlib import closing, nullcontext

import pytest

from analizator import commands_fs, scan_priority
from analizator.artifacts import windows_evtx
from analizator.casedb import CaseDB
from analizator.cli import main
from analizator.contracts.types import Artifact, FileEntry, Partition
from analizator.detect import clamav_scan, yara_scan
from analizator.detect import signatures as file_signatures
from analizator.detect.hashlist import HashDB
from analizator.fsbackend import InProcessFs, WorkerFs
from analizator.gui import jobs
from analizator.worker.bootstrap import TMP_ENV
from analizator.worker.tasks.fs import TaskParamsError, validate


@pytest.mark.parametrize("interrupt", [False, True])
def test_preliminary_scan_finishes_unknown_files_before_revisiting_only_known(tmp_path, monkeypatch, capsys, interrupt):
    pytest.importorskip("yara_x")
    image = tmp_path / "source.raw"
    image.write_bytes(b"synthetic volume")
    case = tmp_path / "case.noindex"
    db = tmp_path / "nsrl.db"
    # The EVTX parser is stubbed, but its real candidate filter runs before the stub.
    known, unknown, disputed = "/known.evtx", "/unknown.evtx", "/conflicting.evtx"
    bodies = {path: f"benign marker {i}".encode().ljust(4096, b"\0")
              for i, path in enumerate((known, unknown, disputed))}
    hits = {p: hashlib.sha256(data).hexdigest() for p, data in bodies.items()}
    with closing(HashDB(str(db))) as hashes:
        hashes.import_lines("nsrl", "good", [hits[known], hits[disputed]])
        hashes.import_lines("test-only", "bad", [hits[disputed]])
    entries = [FileEntry(p, i + 1, "file", len(data)) for i, (p, data) in enumerate(bodies.items())]
    rules = tmp_path / "benign.yar"
    rules.write_text('rule benign { strings: $text = "benign marker" condition: $text }')
    signatures = tmp_path / "clam"
    signatures.mkdir()
    events = []
    current = ""
    hash_walk = []
    real_yara = yara_scan.scan_yara

    class Files:
        fs_type = "ntfs"

        def walk(self, path="/"):
            for entry in entries:
                if current == "hash":
                    hash_walk.append(("entry", entry.path))
                yield entry

        def read(self, path, offset, size):
            if current == "hash":
                events.append((current, path))
                hash_walk.append(("read", path))
            return bodies[path][offset:offset + size]

    class Traced(InProcessFs):
        def digests(self, *args, **kwargs):
            nonlocal current
            current = "hash"
            try:
                return super().digests(*args, **kwargs)
            finally:
                current = ""

        def scan(self, *args, **kwargs):
            if kwargs.get("priority", ("",))[0] == "recognized" and interrupt and not stopped:
                stopped.append(True)
                raise KeyboardInterrupt
            return super().scan(*args, **kwargs)

    def trace_entries(engine):
        def scan(_fs, selected, _errors):
            events.extend((engine, e.path) for e in selected)
            return iter(())

        return scan

    def fake_clam(_fs, selected, _config, _errors, _tmp):
        for e in selected:
            events.append(("clam", e.path))
            yield Artifact("detect.clamav", "test_match", e.path)

    def traced_yara(fs, selected, *args, **kwargs):
        def trace():
            for e in selected:
                events.append(("yara", e.path))
                yield e

        yield from real_yara(fs, trace(), *args, **kwargs)

    stopped = []
    fs = Traced(Files())
    part = Partition(0, 0, image.stat().st_size, "none", "")
    monkeypatch.setattr(commands_fs, "opened", lambda _a: nullcontext((None, fs, part)))
    monkeypatch.setattr(commands_fs, "SCAN_DETECTORS", [("detect.signature", "signatures"), ("windows.evtx", "evtx")])
    monkeypatch.setattr(file_signatures, "scan_signatures", trace_entries("signature"))
    monkeypatch.setattr(windows_evtx, "scan_evtx", trace_entries("evtx"))
    monkeypatch.setattr(commands_fs, "_clamav", lambda spec, _limit: ({}, {"dir": str(signatures)}) if spec else None)
    monkeypatch.setattr(clamav_scan, "scan_clamav", fake_clam)
    monkeypatch.setattr(yara_scan, "scan_yara", traced_yara)
    monkeypatch.setenv(TMP_ENV, str(tmp_path))
    args = ["scan", str(image), "--case", str(case), "--hashdb", str(db), "--yara", str(rules),
            "--clamav", str(signatures), "--preliminary", "--progress", "--json"]
    if interrupt:
        with pytest.raises(KeyboardInterrupt):
            main(args)
        with closing(CaseDB(str(case / "case.db"), readonly=True)) as partial:
            assert {a["source_path"] for a in partial.artifacts()} == {unknown, disputed}
    assert main(args) == 0
    output = capsys.readouterr()
    assert "counting files" not in output.err
    assert "hashes · 0 entries" in output.err
    data = json.loads(output.out)
    assert data["known_files"] == 1
    assert data["preliminary_scan"] == {"deferred": 1, "limit_exceeded": False}
    assert data["yara_coverage"]["files_scanned"] == 3
    assert data["yara_coverage"]["bytes_scanned"] == sum(map(len, bodies.values()))
    expected = [(op, path) for path in bodies for op in ("entry", "read")]
    assert hash_walk == expected
    assert [e for e in events if e[0] != "hash"] == [
        ("signature", unknown), ("signature", disputed), ("evtx", known), ("evtx", unknown), ("evtx", disputed),
        ("clam", unknown), ("clam", disputed), ("yara", unknown), ("yara", disputed),
        ("signature", known), ("clam", known), ("yara", known),
    ]
    assert [e[0] for e in events[:3]] == ["hash"] * 3
    assert image.read_bytes() == b"synthetic volume"
    with closing(CaseDB(str(case / "case.db"), readonly=True)) as recorded:
        assert sum(a["kind"] == "yara_match" for a in recorded.artifacts()) == 3
        assert sum(a["kind"] == "test_match" for a in recorded.artifacts()) == 3
        assert sum(a["kind"] == "ioc_hash_match" for a in recorded.artifacts()) == 1


def test_worker_gets_only_bounded_path_keys_and_validates_second_phase(monkeypatch):
    fs = WorkerFs(None, Partition(0, 0, 123, "none", ""))
    order = scan_priority.KnownOrder()
    order.add("/ordinary")
    packed = order.pack()
    captured = []
    monkeypatch.setattr(fs, "_run", lambda params, **kwargs: captured.append((params, kwargs)) or [])
    assert fs.scan(["yara"], lambda _: None, b"fixture", priority=("recognized", packed)) == []
    params, kwargs = captured[0]
    assert validate({**params, "size": 123})["priority_phase"] == "recognized"
    assert kwargs["files"][scan_priority.FILE] == packed and b"/ordinary" not in packed
    with pytest.raises(TaskParamsError):
        validate({**params, "size": 123, "detectors": ["evtx"]})
    with pytest.raises(ValueError):
        scan_priority.unpack(packed[:-1])


def test_priority_limit_falls_back_to_full_first_pass(monkeypatch):
    monkeypatch.setattr(scan_priority, "MAX_KEYS", 1)
    paths = [FileEntry(f"/{n}", n, "file", 3) for n in range(2)]
    order = scan_priority.KnownOrder()
    for entry in paths:
        order.add(entry.path)
    keys = scan_priority.unpack(order.pack())
    assert order.overflow
    assert list(scan_priority.select(paths, keys, "unrecognized")) == paths
    assert not list(scan_priority.select(paths, keys, "recognized"))


def test_scan_job_can_opt_into_preliminary():
    t = jobs.Target("source.raw")
    assert "--preliminary" not in jobs.scan_job("case.noindex", t, [], hashdb="installed").args
    assert "--preliminary" in jobs.scan_job("case.noindex", t, [], hashdb="installed", preliminary=True).args
    with pytest.raises(ValueError, match="hash database"):
        jobs.scan_job("case.noindex", t, [], preliminary=True)


def test_worker_digest_can_stream_without_pre_count(monkeypatch):
    fs = WorkerFs(None, Partition(0, 0, 123, "none", ""))
    captured = []
    monkeypatch.setattr(fs, "_run", lambda params, **kwargs: captured.append(params) or [])
    assert fs.digests(123, lambda _: None, count_first=False) == []
    params = {**captured[0], "size": 123}
    assert validate(params)["count_first"] is False
    with pytest.raises(TaskParamsError):
        validate({**params, "count_first": 0})
    with pytest.raises(TaskParamsError):
        validate({**params, "op": "scan"})
