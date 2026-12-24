"""Re-import revised Chainsaw reports without guessing at distinct findings."""
import hashlib
import json

import pytest

from analizator.detect.external import new_detections, parse
from tests.test_chainsaw_import import (
    FIRST,
    FIRST_NS,
    SECOND,
    SECOND_NS,
    _aggregate,
    _document,
    _row,
)
from tests.test_external_detections import RULE


def _parse(detections, rows):
    return parse("chainsaw", json.dumps(detections).encode(), rows, "hunt.json")[0]


def _prior(hits):
    return [{"module": a.module, "data": a.data, "timestamp_ns": a.timestamp_ns} for a in hits]


def test_cli_import_modified_export_adds_only_new_members(tmp_path, capsys):
    from analizator.audit import verify
    from analizator.casedb import CaseDB
    from analizator.cli import main
    from analizator.commands import Case
    from analizator.contracts.types import Artifact

    case_path = tmp_path / "test.noindex"
    export = tmp_path / "same-name.json"
    old = json.dumps([_aggregate(_document(FIRST))]).encode()
    extended = json.dumps([_aggregate(_document(SECOND, 45), _document(FIRST))]).encode()
    case = Case(str(case_path), "exam", False)
    try:
        for record, stamp in ((44, FIRST_NS), (45, SECOND_NS)):
            row = _row(record, stamp, record)
            case.db.add_artifact(Artifact("windows.evtx", "evtx_event", "Security.evtx", stamp, row["data"]))
    finally:
        case.close()

    argv = ["import-detections", "--case", str(case_path), "--engine", "chainsaw", "--input", str(export), "--json"]

    def import_report(data):
        export.write_bytes(data)
        assert main(argv) == 0
        assert export.read_bytes() == data
        result = json.loads(capsys.readouterr().out)
        return tuple(result[k] for k in ("stored", "duplicates_exact", "duplicates_incremental"))

    assert import_report(old) == (1, 0, 0)
    assert import_report(extended) == (1, 0, 1)
    assert import_report(extended) == (0, 1, 1)
    db = CaseDB(str(case_path / "case.db"))
    try:
        a, b = db.artifacts("external_detection")
        assert [x["timestamp_ns"] for x in (a, b)] == [FIRST_NS, SECOND_NS]
        assert a["data"]["sha256"] == hashlib.sha256(old).hexdigest() and a["data"]["match"] == 1
        assert b["data"]["sha256"] == hashlib.sha256(extended).hexdigest() and b["data"]["match"] == 1
    finally:
        db.close()
    audit_path = case_path / "audit.jsonl"
    assert verify(str(audit_path)).ok
    entry = json.loads(audit_path.read_text(encoding="utf-8").splitlines()[-1])["event"]
    assert entry["details"]["duplicates_incremental"] == 1
    assert entry["sha256"] == hashlib.sha256(extended).hexdigest()


@pytest.mark.parametrize("difference", ["rule", "time", "level", "no-id", "no-link", "different-artifact", "zero-id"])
def test_uncertain_or_changed_match_is_retained(difference):
    data = [_row(8, FIRST_NS)]
    rule_id = {"no-id": None, "zero-id": "00000000-0000-0000-0000-000000000000"}.get(difference, RULE)
    before = _parse([_aggregate(_document(FIRST), rule_id=rule_id)], data)
    after = _aggregate(_document(FIRST, path="new.evtx"), rule_id=rule_id)
    if difference == "rule":
        after["id"] = "33e792c0-904b-4e31-b891-123456789abc"
    if difference == "time":
        after = _aggregate(_document(SECOND))
        data = [_row(9, SECOND_NS)]
    if difference == "level":
        after["level"] = "medium"
    if difference == "no-link":
        data = [_row(8, FIRST_NS), _row(9, FIRST_NS)]
    if difference == "different-artifact":
        data = [_row(9, FIRST_NS)]
    current = _parse([after], data)
    assert new_detections("chainsaw", current, _prior(before)) == (current, 0, 0)


def test_multiple_candidates_in_same_export_are_preserved():
    rows = [_row(8, FIRST_NS)]
    one = _parse([_aggregate(_document(FIRST))], rows)
    two = _parse([_aggregate(_document(FIRST)), _aggregate(_document(FIRST, path="another.evtx"))], rows)
    assert new_detections("chainsaw", two, _prior(one)) == (two, 0, 0)
    revised = _parse([_aggregate(_document(FIRST, path="renamed.evtx"))], rows)
    assert new_detections("chainsaw", revised, _prior(two)) == (revised, 0, 0)


def test_individual_requires_exact_time_before_filtering_revised_reports():
    row = _aggregate(_document(FIRST))
    row["kind"] = "individual"
    row["document"], = row.pop("documents")
    before = _parse([row], [_row(8, FIRST_NS)])
    revised = _parse([dict(row, timestamp=SECOND)], [_row(8, FIRST_NS)])
    assert revised[0].data["artifact_id"] == 8  # individual importer retains its legacy locator behavior
    assert new_detections("chainsaw", revised, _prior(before)) == (revised, 0, 0)
