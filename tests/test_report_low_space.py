"""DFIR-58: inject a real partial file write followed by ENOSPC, through the report CLI."""
import errno
import hashlib
import json
import os
from contextlib import closing

import pytest

from analizator import commands_report
from analizator.audit import verify
from analizator.cli import main
from analizator.commands import Case
from analizator.contracts.types import Artifact, ImageInfo


def test_large_case_report_does_not_publish_partial_output(tmp_path, monkeypatch, capsys):
    case_dir = tmp_path / "large.noindex"
    output = case_dir / "report.json"
    evidence = tmp_path / "evidence.raw"
    evidence.write_bytes(b"synthetic immutable evidence")
    original_hash = hashlib.sha256(evidence.read_bytes()).digest()
    with closing(Case(str(case_dir), "analyst", allow_indexing=False)) as case:
        case.db.add_evidence(ImageInfo(str(evidence), evidence.stat().st_size, "raw"))
        case.audit.append("analyst", "synthetic_setup", "ordinary fixture")
        for index in range(2500):
            case.db.add_artifact(Artifact("fixture.log", "ordinary", f"/file/{index:04}", index,
                                          {"text": "record " + "x" * 512}))
    audit_path = case_dir / "audit.jsonl"
    before = audit_path.read_bytes()
    fill = commands_report._fill_output
    attempts = []

    def disk_full(fh, data):
        assert len(data) > 1024 * 1024
        fh.write(data[:65536])
        fh.flush()
        attempts.append(fh.tell())
        raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))

    args = ["report", "--case", str(case_dir), "--out", str(output)]
    first = b"previous complete report"
    monkeypatch.setattr(commands_report, "_fill_output", disk_full)
    assert main(args) == 1 and not output.exists()
    assert "no new output was published" in capsys.readouterr().err
    output.write_bytes(first)
    assert main([*args, "--force"]) == 1 and output.read_bytes() == first
    assert "no new output was published" in capsys.readouterr().err
    assert attempts == [65536, 65536]
    assert audit_path.read_bytes() == before
    assert not list(case_dir.glob(".analizator-output-*.partial"))

    monkeypatch.setattr(commands_report, "_fill_output", fill)
    assert main([*args, "--force"]) == 0
    data = output.read_bytes()
    doc = json.loads(data)
    artifact_table = next(b for b in doc["blocks"] if b.get("headers", [])[:4] == ["#", "Time", "Severity", "Module"])
    assert len(artifact_table["rows"]) == 2500
    last = json.loads(audit_path.read_bytes().splitlines()[-1])["event"]
    assert last["action"] == "report_export"
    assert last["sha256"] == hashlib.sha256(data).hexdigest()
    assert verify(str(audit_path)).ok
    assert hashlib.sha256(evidence.read_bytes()).digest() == original_hash


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlink acceptance")
def test_force_does_not_overwrite_symlink_target(tmp_path):
    case_dir = tmp_path / "case.noindex"
    with closing(Case(str(case_dir), "analyst", allow_indexing=False)):
        pass
    original = case_dir / "evidence.raw"
    original.write_bytes(b"unchanged")
    output = case_dir / "report.html"
    output.symlink_to(original)
    assert main(["report", "--case", str(case_dir), "--out", str(output), "--force"]) == 1
    assert output.is_symlink() and original.read_bytes() == b"unchanged"


def test_report_distinguishes_a_complete_file_from_a_failed_audit(tmp_path, monkeypatch, capsys):
    from analizator.audit import AuditLog

    case_dir = tmp_path / "case.noindex"
    output = case_dir / "report.json"
    with closing(Case(str(case_dir), "analyst", allow_indexing=False)) as case:
        case.audit.append("analyst", "synthetic_setup", "ordinary fixture")

    def fail_audit(*_args, **_kwargs):
        raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))

    monkeypatch.setattr(AuditLog, "append", fail_audit)
    assert main(["report", "--case", str(case_dir), "--out", str(output)]) == 1
    assert "audit entry could not be confirmed" in capsys.readouterr().err
    assert json.loads(output.read_bytes())["schema"] == "analizator.case-report"


def test_report_without_force_respects_a_concurrent_destination(tmp_path, monkeypatch):
    case_dir = tmp_path / "case.noindex"
    output = case_dir / "report.json"
    with closing(Case(str(case_dir), "analyst", allow_indexing=False)) as case:
        case.audit.append("analyst", "synthetic_setup", "ordinary fixture")
    fill = commands_report._fill_output

    def write_and_compete(fh, data):
        fill(fh, data)
        output.write_bytes(b"other writer")

    monkeypatch.setattr(commands_report, "_fill_output", write_and_compete)
    assert main(["report", "--case", str(case_dir), "--out", str(output)]) == 1
    assert output.read_bytes() == b"other writer"
    assert not list(case_dir.glob(".analizator-output-*.partial"))
