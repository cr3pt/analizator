"""Contracts observed in real Zircolite v4.11.0 exports of synthetic records."""
import csv
import io
import json
from pathlib import Path

FIXTURES = Path(__file__).parent / "data" / "zircolite-4.11"
ID = "6b04be23-549c-4c38-9b48-7d3451ccff6e"


def _lines(name):
    return [json.loads(line) for line in (FIXTURES / name).read_text(encoding="utf-8").splitlines()]


def _csv(name, delimiter=","):
    # The summary Jinja template emits blank space before the header.
    text = (FIXTURES / name).read_text(encoding="utf-8").lstrip()
    return list(csv.DictReader(io.StringIO(text, newline=""), delimiter=delimiter))


def test_detection_export_distinguishes_alerts_and_nested_evidence():
    rules = json.loads((FIXTURES / "detections.json").read_text(encoding="utf-8"))
    correlation, = [rule for rule in rules if rule.get("result_type") == "correlation"]
    ordinary, = [rule for rule in rules if not rule.get("result_type")]
    assert correlation["id"] == ID
    assert correlation["count"] == correlation["alert_count"] == 1
    assert correlation["event_count"] == 2
    alert, = correlation["matches"]
    assert alert["result_type"] == "correlation" and alert["event_count"] == 2
    events = [entry["event"] for entry in alert["evidence"]]
    assert [event["EventRecordID"] for event in events] == [10, 11]
    assert events[1]["SystemTime"] == "2026-01-01T00:00:01.2345678Z"
    assert alert["SystemTime"] == "2026-01-01T00:00:01.235Z"
    assert ordinary["matches"][0]["EventRecordID"] == 12

    row, = [r for r in _lines("detections.ndjson") if r.get("result_type") == "correlation"]
    assert row["id"] == ID and row["evidence"] == alert["evidence"] and "matches" not in row
    row, = [r for r in _csv("detections.csv", ";") if r["result_type"] == "correlation"]
    assert row["rule_count"] == "1" and row["event_count"] == "2"
    assert json.loads(row["evidence"]) == alert["evidence"]


def test_summary_count_is_not_membership():
    rows = _csv("summary.csv")
    assert len(rows) == 2
    assert {row["count"] for row in rows} == {"1"}
    assert set(rows[0]) == {"rule_title", "rule_id", "rule_level", "count", "description"}
    for profile in ("minimal", "standard"):
        alert, = [r for r in _lines(f"timeline-{profile}.jsonl") if r["RuleTitle"] == "Synthetic pair"]
        assert alert["EventID"] is None and "Events: 2" in alert["Details"]
        assert "AllFields" not in alert and "RowType" not in alert and "EvidenceRefs" not in alert
    row, = [r for r in _lines("all-minimal.jsonl") if r["RowType"] == "correlation"]
    assert row["Matches"][0]["RuleID"] == ID
    assert "EvidenceRefs" not in row and "EventCount" not in row


def test_timeline_either_embeds_members_or_refers_to_source_rows():
    row, = [r for r in _lines("timeline-full.jsonl") if r["RuleID"] == ID]
    assert row["AllFields"]["result_type"] == "correlation"
    assert [e["event"]["EventRecordID"] for e in row["AllFields"]["evidence"]] == [10, 11]
    rows = _lines("all-standard.jsonl")
    alert, = [r for r in rows if r["RowType"] == "correlation"]
    events = {r["EventRef"]: r for r in rows if r["RowType"] == "event"}
    assert len(events) == 4 and alert["EventCount"] == 2
    assert [events[key]["RecordID"] for key in alert["EvidenceRefs"]] == [10, 11]
    # The source records behind the correlation did not match a standalone rule.
    assert [events[key]["MatchCount"] for key in alert["EvidenceRefs"]] == [0, 0]


def test_import_alert_does_not_link_even_with_accidental_locator():
    from analizator.detect.external import parse

    rules = json.loads((FIXTURES / "detections.json").read_bytes())
    alert = rules[0]["matches"][0]
    # Even coincidentally event-shaped fields must not turn a summary into an event.
    alert.update(Computer="LAB-01", Channel="Application", EventID=9001, EventRecordID=11)
    alert.pop("evidence")
    row = {"id": 8, "timestamp_ns": 1767225601235000000,
           "data": {"computer": "lab-01", "channel": "Application", "event_id": 9001, "record_id": 11}}
    hits, skipped = parse("zircolite", json.dumps(rules).encode(), [row], "export.json")
    assert len(hits) == 2 and skipped == 0
    data = hits[0].data
    assert data["detection_kind"] == "correlation_summary"
    assert data["correlation_summary"] == {"alert_id": alert["alert_id"], "reported_event_count": 2}
    assert data["source_time"] == alert["SystemTime"] and data["locator"] is None
    assert hits[0].timestamp_ns is None and not {"artifact_id", "group_key"}.intersection(data)


def test_partial_markers_do_not_fall_back_to_event_or_shift_export_positions():
    from analizator.detect.external import parse

    correlation, ordinary = json.loads((FIXTURES / "detections.json").read_bytes())
    alert = correlation["matches"][0]
    event = ordinary["matches"][0]
    without_inner_marker = {k: v for k, v in alert.items() if k != "result_type"}
    rules = [{**correlation, "matches": [without_inner_marker]}, {**ordinary, "matches": [alert, event]}]
    (hit,), skipped = parse("zircolite", json.dumps(rules).encode(), [], "export.json")
    assert skipped == 1
    assert hit.data["row"] == hit.data["match"] == 2
    raw = json.dumps(correlation).encode() + b"\n" + json.dumps(ordinary).encode()
    (hit,), skipped = parse("zircolite", raw, [], "export.jsonl")
    assert skipped == 1 and hit.data["title"] == ordinary["title"]


def test_import_stock_json_through_cli_is_idempotent(tmp_path, capsys):
    import hashlib

    from analizator.audit import verify
    from analizator.casedb import CaseDB
    from analizator.cli import main
    from analizator.commands import Case
    from analizator.contracts.types import Artifact

    case_path = tmp_path / "test.noindex"
    export = FIXTURES / "detections.json"
    case = Case(str(case_path), "exam", False)
    try:
        rows = ((10, 9001, 1767225600123456700), (11, 9001, 1767225601234567800), (12, 9002, 12))
        for record, event, stamp in rows:
            case.db.add_artifact(Artifact("windows.evtx", "evtx_event", "Application.evtx", stamp, {
                "computer": "LAB-01", "channel": "Application", "event_id": event, "record_id": record,
            }))
    finally:
        case.close()

    argv = ["import-detections", "--case", str(case_path), "--engine", "zircolite", "--input", str(export), "--json"]
    provenance = {"engine": "zircolite", "export_profile": "grouped-json", "parser_version": 1,
                  "engine_version": None, "sha256": hashlib.sha256(export.read_bytes()).hexdigest()}
    for expected in (4, 0):
        assert main(argv) == 0
        summary = json.loads(capsys.readouterr().out)
        assert {k: summary[k] for k in provenance} == provenance
        assert summary["found"] == 4 and summary["linked"] == 3
        assert summary["unlinked"] == 0 and summary["correlation_summaries"] == 1
        assert summary["stored"] == expected and summary["duplicates_exact"] == 4 - expected
    db = CaseDB(str(case_path / "case.db"))
    try:
        detections = db.artifacts("external_detection")
        alert, = [a for a in detections if a["data"].get("detection_kind") == "correlation_summary"]
        first, second = sorted(
            (a for a in detections if a["data"].get("detection_kind") == "correlation_member"),
            key=lambda a: a["data"]["evidence_index"],
        )
        ordinary, = [a for a in detections if "detection_kind" not in a["data"]]
        for member, (record, _, stamp) in zip((first, second), rows[:2], strict=True):
            data = member["data"]
            assert data["correlation_key"] == alert["data"]["key"]
            assert data["locator"][-1] == record and member["timestamp_ns"] == stamp
            source, = [a for a in db.artifacts("evtx_event") if a["id"] == data["artifact_id"]]
            assert source["data"]["record_id"] == record
        assert all({k: a["data"][k] for k in provenance} == provenance for a in detections)
        assert alert["data"]["row"] == alert["data"]["match"] == 1
        assert alert["timestamp_ns"] is None and ordinary["timestamp_ns"] == 12
    finally:
        db.close()
    events = []
    audit = verify(str(case_path / "audit.jsonl"), on_event=lambda _, event: events.append(event))
    assert audit.ok
    imports = [event for event in events if event.action == "import_detections"]
    assert len(imports) == 2
    for event in imports:
        assert event.sha256 == provenance["sha256"]
        assert {k: event.details[k] for k in provenance} == provenance


def test_member_link_uses_no_alert_time_or_ambiguous_or_recovered_event():
    from analizator.detect.external import parse

    raw = (FIXTURES / "detections.json").read_bytes()
    identity = {"computer": "lab-01", "channel": "Application", "event_id": 9001, "record_id": 11}
    row = {"id": 8, "timestamp_ns": 1767225601234567800, "data": identity}

    def member(rows):
        hits, _ = parse("zircolite", raw, rows, "export.json")
        hit, = [h for h in hits if h.data.get("evidence_index") == 2]
        return hit

    rounded = dict(row, id=9, timestamp_ns=1767225601235000000)
    recovered = dict(row, id=10, data=dict(identity, recovered=True))
    for candidates in ([rounded], [recovered], [row, dict(row, id=11)]):
        hit = member(candidates)
        assert hit.data["source_time"] == "2026-01-01T00:00:01.2345678Z"
        assert hit.timestamp_ns is None and "artifact_id" not in hit.data
    hit = member([rounded, recovered, row])
    assert hit.data["artifact_id"] == 8 and hit.timestamp_ns == row["timestamp_ns"]
    assert hit.data["member_source"] == {
        "event_id": "0:2", "source_table": "logs", "original_logfile": "dfir11-input.jsonl",
    }


def test_missing_member_fields_stay_unlinked_and_old_summary_is_not_duplicated():
    from analizator.detect.external import new_detections, parse

    rules = json.loads((FIXTURES / "detections.json").read_bytes())
    summary = rules[0]["matches"][0]
    one, two = summary["evidence"]
    one["event"]["Timestamp"] = one["event"].pop("SystemTime")
    two["event"]["RecordID"] = two["event"].pop("EventRecordID")
    summary["evidence"] = [one, {"event_id": "not-a-record"}, two]
    rows = [
        {"id": record, "timestamp_ns": stamp, "data": {
            "computer": "lab-01", "channel": "Application", "event_id": 9001, "record_id": record,
        }} for record, stamp in ((10, 1767225600123456700), (11, 1767225601234567800))
    ]
    hits, _ = parse("zircolite", json.dumps(rules).encode(), rows, "export.json")
    new, exact, overlap = new_detections("zircolite", hits, [{"data": hits[0].data}, {"data": hits[-1].data}])
    assert exact == 2 and overlap == 0
    assert [h.data["evidence_index"] for h in new] == [1, 3]
    assert all(h.data["correlation_key"] == hits[0].data["key"] for h in new)
    assert all(h.timestamp_ns is None and "artifact_id" not in h.data for h in new)


def test_member_identity_is_not_matched_by_a_truncated_host():
    from analizator.detect.external import parse

    rules = json.loads((FIXTURES / "detections.json").read_bytes())
    member = rules[0]["matches"][0]["evidence"][1]["event"]
    member["Computer"] = "x" * 512 + "-different"
    row = {"id": 8, "timestamp_ns": 1767225601234567800,
           "data": {"computer": "x" * 512, "channel": "Application", "event_id": 9001, "record_id": 11}}
    hits, _ = parse("zircolite", json.dumps(rules).encode(), [row], "export.json")
    hit, = [h for h in hits if h.data.get("evidence_index") == 2]
    assert hit.data["locator"] is None and "artifact_id" not in hit.data
