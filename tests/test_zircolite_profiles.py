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
