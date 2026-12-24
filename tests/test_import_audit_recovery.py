"""Recover committed import receipts without duplicating or rewriting the audit."""
import hashlib
import json

import pytest

from analizator import audit as journal
from analizator.casedb import CaseDB
from analizator.cli import main
from analizator.commands import Case
from analizator.detect.external import KIND


def _setup(tmp_path):
    case_path = tmp_path / "test.noindex"
    export = tmp_path / "findings.json"
    export.write_bytes(b'[{"RuleTitle":"First"},{"RuleTitle":"Second"}]')
    case = Case(str(case_path), "exam", False)
    try:
        case.audit.append("exam", "earlier_action", "prior evidence")
    finally:
        case.close()
    argv = ["import-detections", "--case", str(case_path), "--engine", "hayabusa",
            "--input", str(export), "--examiner", "original", "--json"]
    return case_path, export, argv


def _state(case_path):
    db = CaseDB(str(case_path / "case.db"))
    try:
        return db.artifacts(KIND), db.pending_import_audit()
    finally:
        db.close()


@pytest.mark.parametrize("when", ["before_append", "before_acknowledgement", "before_sidecar"])
def test_committed_import_recovered_once(tmp_path, capsys, monkeypatch, when):
    case_path, export, argv = _setup(tmp_path)
    audit = case_path / "audit.jsonl"
    original_log = audit.read_bytes()
    digest = hashlib.sha256(export.read_bytes()).hexdigest()

    def interrupt(*args, **kwargs):
        raise KeyboardInterrupt

    with monkeypatch.context() as patch:
        if when == "before_append":
            patch.setattr(journal.AuditLog, "append_import_once", interrupt)
        elif when == "before_acknowledgement":
            patch.setattr(CaseDB, "acknowledge_import_audit", interrupt)
        else:
            atomic = journal._atomic_text

            def interrupt_sidecar(path, text):
                if str(path).endswith(".head"):
                    raise KeyboardInterrupt
                atomic(path, text)

            patch.setattr(journal, "_atomic_text", interrupt_sidecar)
        with pytest.raises(KeyboardInterrupt):
            main(argv)

    findings, ((import_id, receipt),) = _state(case_path)
    assert len(findings) == 2 and receipt["details"]["stored"] == 2
    interrupted_log = audit.read_bytes()
    assert interrupted_log.startswith(original_log)
    if when == "before_append":
        assert interrupted_log == original_log
        assert main([*argv, "--preview"]) == 0
        assert json.loads(capsys.readouterr().out)["would_store"] == 0
        assert _state(case_path)[1] and audit.read_bytes() == original_log
    if when == "before_sidecar":
        assert not journal.verify(str(audit)).ok
        # The CLI itself can recover a journaled sidecar, then records this separate retry.
        assert main(argv) == 0
        assert json.loads(capsys.readouterr().out)["duplicates_exact"] == 2
    export.unlink()  # A committed receipt is enough even if the source export moved.
    for _ in range(2):
        Case(str(case_path), "different-examiner", False).close()
    assert _state(case_path) == (findings, [])
    assert audit.read_bytes().startswith(interrupted_log)
    events = []
    assert journal.verify(str(audit), on_event=lambda _, e: events.append(e)).ok
    recovered, = [e for e in events if e.details.get("import_id") == import_id]
    assert recovered.action == "import_detections" and recovered.actor == "original"
    assert recovered.details["stored"] == 2 and recovered.sha256 == digest
    assert recovered.target == str(export)
    assert sum(e.action == "import_detections" for e in events) == (2 if when == "before_sidecar" else 1)


def test_damaged_journal_is_not_rewritten_or_acknowledged(tmp_path, monkeypatch, capsys):
    case_path, _, argv = _setup(tmp_path)
    audit = case_path / "audit.jsonl"

    def interrupt(*args, **kwargs):
        raise KeyboardInterrupt

    with monkeypatch.context() as patch:
        patch.setattr(journal.AuditLog, "append_import_once", interrupt)
        with pytest.raises(KeyboardInterrupt):
            main(argv)

    with audit.open("ab") as file:
        file.write(b'{"event":')
    damaged = audit.read_bytes()
    with pytest.raises(ValueError, match="audit log corrupt"):
        Case(str(case_path), "exam", False)
    assert main(argv) == 3
    assert json.loads(capsys.readouterr().out)["audit_ok"] is False
    assert audit.read_bytes() == damaged and len(_state(case_path)[1]) == 1
