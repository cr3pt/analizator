"""Late EVTX links are separate from immutable detection imports."""
import json

import pytest

from analizator import audit
from analizator.casedb import CaseDB
from analizator.cli import main
from analizator.commands import Case
from analizator.contracts.types import Artifact
from analizator.detect.external import KIND, LINK_KIND
from tests.test_zircolite_profiles import FIXTURES

FIRST = 1767225600123456700
SECOND = 1767225601234567800


def _event(case, record, stamp, *, recovered=False, source="Application.evtx"):
    return case.db.add_artifact(Artifact("windows.evtx", "evtx_event", source, stamp, {
        "computer": "LAB-01", "channel": "Application", "event_id": 9001 if record < 12 else 9002,
        "record_id": record, "recovered": recovered,
    }))


def _import(tmp_path, capsys):
    folder = str(tmp_path / "test.noindex")
    Case(folder, "exam", False).close()
    export = FIXTURES / "detections.json"
    assert main(["import-detections", "--case", folder, "--engine", "zircolite", "--input", str(export), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["linked"] == 0
    return folder, ["rematch-detections", "--case", folder, "--json"]


def test_rematch_uses_member_time_and_preserves_original_import(tmp_path, capsys):
    folder, argv = _import(tmp_path, capsys)
    case = Case(folder, "exam", False)
    try:
        # The same apparent EventRecordID is not sufficient when the alert/member times differ.
        _event(case, 11, 1767225601235000000)
        _event(case, 11, SECOND, recovered=True)
        a = _event(case, 10, FIRST)
        before = case.db.artifacts(KIND)
    finally:
        case.close()

    assert main(argv) == 0
    result = json.loads(capsys.readouterr().out)
    assert result == {"audit_ok": True, "already_linked": 0, "summaries": 1,
                      "insufficient_source": 0, "no_event": 2, "ambiguous": 0, "stored": 1}
    case = Case(folder, "exam", False)
    try:
        link, = case.db.artifacts(LINK_KIND)
        member, = [r for r in before if r["data"].get("evidence_index") == 1]
        assert link["data"]["detection_artifact_id"] == member["id"]
        assert link["data"]["artifact_id"] == a and link["data"]["event_timestamp_ns"] == FIRST
        assert link["timestamp_ns"] is None
        assert case.db.artifacts(KIND) == before
        # A genuine later match is still refused when there are two indistinguishable live candidates.
        b = _event(case, 11, SECOND)
        _event(case, 11, SECOND, source="other.evtx")
        _event(case, 12, 1767225602345678900)
    finally:
        case.close()

    assert main(argv) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["already_linked"] == result["ambiguous"] == result["stored"] == 1
    assert result["no_event"] == 0
    assert main(argv) == 0
    assert json.loads(capsys.readouterr().out)["stored"] == 0
    db = CaseDB(f"{folder}/case.db")
    try:
        assert db.artifacts(KIND) == before
        assert {r["data"]["event_timestamp_ns"] for r in db.artifacts(LINK_KIND)} == {FIRST, 1767225602345678900}
        assert all(r["data"]["artifact_id"] != b for r in db.artifacts(LINK_KIND))
    finally:
        db.close()


def test_rematch_replays_its_audit_and_ignores_untyped_old_zircolite(tmp_path, capsys, monkeypatch):
    folder, argv = _import(tmp_path, capsys)
    case = Case(folder, "exam", False)
    try:
        _event(case, 10, FIRST)
        case.db.add_artifact(Artifact("detect.external", KIND, "legacy.json", None, {
            "engine": "zircolite", "locator": ["LAB-01", "Application", 9001, 10],
            "source_time": "2026-01-01T00:00:00.1234567Z",
        }))
    finally:
        case.close()

    def interrupt(*args, **kwargs):
        raise KeyboardInterrupt

    with monkeypatch.context() as patch:
        patch.setattr(audit.AuditLog, "append_rematch_once", interrupt)
        with pytest.raises(KeyboardInterrupt):
            main(argv)
    Case(folder, "other-examiner", False).close()
    Case(folder, "other-examiner", False).close()
    events = []
    assert audit.verify(f"{folder}/audit.jsonl", on_event=lambda _, e: events.append(e)).ok
    entry, = [e for e in events if e.action == "rematch_detections"]
    assert entry.details["stored"] == entry.details["insufficient_source"] == 1
    assert entry.actor != "other-examiner"


def test_rematch_refuses_broken_audit_without_changing_case(tmp_path, capsys):
    from pathlib import Path

    folder, argv = _import(tmp_path, capsys)
    case = Case(folder, "exam", False)
    try:
        _event(case, 10, FIRST)
    finally:
        case.close()

    with (Path(folder) / "audit.jsonl").open("ab") as log:
        log.write(b"broken\n")
    before = {p.name: p.read_bytes() for p in Path(folder).iterdir() if p.is_file()}
    assert main(argv) == 3
    assert json.loads(capsys.readouterr().out) == {"audit_ok": False}
    assert {p.name: p.read_bytes() for p in Path(folder).iterdir() if p.is_file()} == before
