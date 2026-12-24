"""Chainsaw hunt v2.18.1 aggregate shape (synthetic EVTX members)."""
import hashlib
import json

import pytest

from analizator.detect.external import parse
from tests.test_external_detections import ROW, RULE, SYSTEM

FIRST = "2023-01-01T00:00:01.1234567Z"
SECOND = "2023-01-01T01:00:02.7654321+01:00"
FIRST_NS = 1672531201123456700
SECOND_NS = 1672531202765432100


def _document(stamp, record=44, *, path="C:/logs/Security.evtx"):
    return {"kind": "evtx", "path": path, "data": {"Event": {"System": {
        **SYSTEM, "EventRecordID": record, "TimeCreated_attributes": {"SystemTime": stamp},
    }}}}


def _aggregate(*docs, rule_id=RULE):
    row = {"kind": "aggregate", "name": "Synthetic detection", "level": "high", "timestamp": FIRST,
           "documents": list(docs)}
    return {**row, "id": rule_id} if rule_id is not None else row


def _row(i, stamp, record=44, **data):
    return {**ROW, "id": i, "timestamp_ns": stamp, "data": {**ROW["data"], "record_id": record, **data}}


@pytest.mark.parametrize("line", [False, True], ids=["json", "jsonl"])
def test_aggregate_preserves_member_time_path_and_original_position(line):
    row = _aggregate(_document(FIRST), {"kind": "mft"}, _document(SECOND, path="D:/second/Security.evtx"))
    raw = json.dumps(row if line else [row]).encode() + b"\n"
    hits, skipped = parse("chainsaw", raw, [_row(8, FIRST_NS), _row(9, SECOND_NS)], "hunt.json")
    assert skipped == 0
    assert [a.timestamp_ns for a in hits] == [FIRST_NS, SECOND_NS]
    assert [a.data["source_time"] for a in hits] == [FIRST, SECOND]
    assert [a.data["aggregate_time"] for a in hits] == [FIRST, FIRST]
    assert [a.data["document_path"] for a in hits] == ["C:/logs/Security.evtx", "D:/second/Security.evtx"]
    assert [(a.data["row"], a.data["match"], a.data["artifact_id"]) for a in hits] == [(1, 1, 8), (1, 3, 9)]
    assert [a.data["group_key"] for a in hits] == [f"{RULE}:8", f"{RULE}:9"]
    digest = hashlib.sha256(raw).hexdigest()
    assert [a.data["key"] for a in hits] == [f"chainsaw:{digest}:0:0", f"chainsaw:{digest}:0:2"]
    assert all(a.source_path == "hunt.json" and a.data["detection_kind"] == "aggregate" for a in hits)


@pytest.mark.parametrize("stamp", [None, "2023-01-01T00:00:01.1234567", "2023-01-01T00:00:01.1234567-00:00",
                                   "2023-01-01T00:00:01.123456701Z", "2023-01-01T00:00:61Z"])
def test_no_aggregate_link_using_group_time_or_approximation(stamp):
    raw = json.dumps([_aggregate(_document(stamp), rule_id=None)]).encode()
    hits, _ = parse("chainsaw", raw, [_row(8, FIRST_NS)], "hunt.json")
    hit, = hits
    assert hit.data["source_time"] == (stamp or "") and hit.data["aggregate_time"] == FIRST
    assert hit.timestamp_ns is None and hit.data["rule_id"] == ""
    assert "artifact_id" not in hit.data and "group_key" not in hit.data


def test_ambiguous_live_hit_is_unlinked_but_recovered_row_does_not_block_safe_match():
    raw = json.dumps([_aggregate(_document(FIRST), rule_id=None)]).encode()
    live = _row(8, FIRST_NS)
    ambiguous, _ = parse("chainsaw", raw, [live, _row(10, FIRST_NS)], "hunt.json")
    assert ambiguous[0].timestamp_ns is None and "artifact_id" not in ambiguous[0].data
    linked, _ = parse("chainsaw", raw, [live, _row(10, FIRST_NS, recovered=True)], "hunt.json")
    assert linked[0].data["artifact_id"] == 8 and "group_key" not in linked[0].data


def test_cli_reimport_stays_idempotent(tmp_path, capsys):
    from analizator.audit import verify
    from analizator.casedb import CaseDB
    from analizator.cli import main
    from analizator.commands import Case
    from analizator.contracts.types import Artifact

    case_path = tmp_path / "test.noindex"
    export = tmp_path / "hunt.jsonl"
    export.write_text(json.dumps(_aggregate(_document(FIRST), _document(SECOND, 45))) + "\n", encoding="utf-8")
    case = Case(str(case_path), "exam", False)
    try:
        for record, stamp in ((44, FIRST_NS), (45, SECOND_NS)):
            row = _row(8, stamp, record)
            case.db.add_artifact(Artifact("windows.evtx", "evtx_event", "Security.evtx", stamp, row["data"]))
    finally:
        case.close()

    argv = ["import-detections", "--case", str(case_path), "--engine", "chainsaw", "--input", str(export), "--json"]
    for expected in (2, 0):
        assert main(argv) == 0
        summary = json.loads(capsys.readouterr().out)
        assert summary["found"] == summary["linked"] == 2 and summary["stored"] == expected
    db = CaseDB(str(case_path / "case.db"))
    try:
        assert [art["timestamp_ns"] for art in db.artifacts("external_detection")] == [FIRST_NS, SECOND_NS]
        assert len(db.artifacts("evtx_event")) == 2
    finally:
        db.close()
    assert verify(str(case_path / "audit.jsonl")).ok
