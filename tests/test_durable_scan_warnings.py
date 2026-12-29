"""Partial results stay visible after reopening and in the evidence report."""
import csv
import hashlib
from contextlib import closing, nullcontext
from pathlib import Path
from types import SimpleNamespace

from analizator import commands_export, commands_fs
from analizator.audit import verify
from analizator.case_scans import read
from analizator.cli import main
from analizator.commands import Case
from analizator.contracts.types import Artifact
from analizator.hashing import hash_chunks


def test_scan_diagnostics_are_reopened_and_exported(tmp_path: Path):
    path = "/Volumes/media/image.E01"
    folder = tmp_path / "test.noindex"
    warning = "/logs/overlong: cannot decode records after byte 1048576"
    with closing(Case(str(folder), "test", False)) as case:
        case.audit.append("test", "scan_start", path, details={"run_id": "current", "partition": 2})
        commands_fs._audit_disk_done(
            case, path, {"run_id": "current", "result": {"status": "partial", "errors": 1, "artifacts": {}},
                         "warnings": [warning, warning]}, replay=False)
        case.audit.append("test", "scan_start", path, details={"run_id": "older", "partition": 3})
        case.audit.append("test", "scan_done", path, details={"run_id": "older", "status": "partial", "errors": 2})
    scans, verified = read(folder, include_warning_details=True)
    assert verified and scans[0].warning_details is None and scans[1].warning_details == (warning,)
    out = tmp_path / "report.json"
    assert main(["report", "--case", str(folder), "--out", str(out), "--format", "json"]) == 0
    report = out.read_text()
    assert "Recorded scan and hash list warnings" in report
    assert warning in report
    assert "2 warning(s); individual messages were not recorded." in report


def test_hashlist_default_uncapped_and_partial_has_reasons(tmp_path, monkeypatch, capsys):
    calls = []

    def digests(limit, sink, _path):
        calls.append(limit)
        if limit is not None:
            return ["/large: skipped by explicit test limit"]
        d = hash_chunks(iter(()))
        sink(Artifact("detect.hashlist", "file_digest", "/empty", None,
                      {"size": 0, "sha256": d.sha256, "sha1": d.sha1, "md5": d.md5}))
        return []

    fs = SimpleNamespace(digests=digests)
    monkeypatch.setattr(commands_export, "opened", lambda a: nullcontext((None, fs, SimpleNamespace(index=0))))
    folder = tmp_path / "test.noindex"
    args = ["hashlist", "image.E01", "--case", str(folder)]
    full, partial = tmp_path / "full.csv", tmp_path / "partial.csv"
    assert main([*args, "--out", str(full)]) == 0
    with full.open() as stream:
        assert list(csv.DictReader(stream))[0]["sha256"] == hashlib.sha256(b"").hexdigest()
    assert main([*args, "--out", str(partial), "--max-size", "1"]) == 4
    assert calls == [None, 1]
    result = capsys.readouterr()
    assert "status=partial" in result.out and "/large: skipped" in result.err
    seen = []
    assert verify(str(folder / "audit.jsonl"), on_event=lambda _, e: seen.append(e)).ok
    done = [event for event in seen if event.action == "hashlist_done"]
    assert done[1].details["warning_details"] == ["/large: skipped by explicit test limit"]
    assert done[1].sha256 == hashlib.sha256(partial.read_bytes()).hexdigest()
    assert partial.exists()
