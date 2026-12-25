"""Saved hits identify the effective EVTX rule set without rewriting earlier findings."""
import json

from analizator import commands_fs
from analizator.audit import verify
from analizator.cli import main
from analizator.commands import Case
from tests.test_multihost_case import _fixture_backend, fixture_evtx


def test_scan_and_evtx_rules_preserve_first_saved_ruleset(tmp_path, monkeypatch, capsys):
    evidence = tmp_path / "synthetic.evtx"
    evidence.write_bytes(fixture_evtx("TEST", "Security", 1, [(1_800_000_000 * 10_000_000, 42, {})]))
    pack = tmp_path / "rules.json"
    shared = {
        "title": "Synthetic shared rule",
        "id": "test-shared",
        "detection": {"e": {"EventID": 42}, "condition": "e"},
    }
    added = {**shared, "id": "test-added", "title": "Synthetic added rule"}
    pack.write_text(json.dumps([shared]), encoding="utf-8")
    monkeypatch.setattr(commands_fs, "opened", _fixture_backend)
    monkeypatch.setattr(commands_fs, "USE_WORKER", False)
    flags = [f"--no-{name}" for _, name in commands_fs.SCAN_DETECTORS if name != "evtx"]
    case_path = tmp_path / "test.noindex"

    def hits():
        case = Case(str(case_path), None, False)
        try:
            return {r["data"]["rule_id"]: r for r in case.db.artifacts() if r["kind"] == "evtx_rule_match"}
        finally:
            case.close()

    assert main(["scan", str(evidence), "--case", str(case_path), "--evtx-rules", str(pack), "--json", *flags]) == 0
    scan = json.loads(capsys.readouterr().out)
    first = scan["evtx_ruleset"]
    assert scan["artifacts"]["evtx_rules"] == 1
    assert first["id"] == "evtx-sha256:" + first["sha256"]
    assert len(first["sha256"]) == 64
    original = hits()["test-shared"]
    assert original["data"]["ruleset"] == first

    pack.write_text(json.dumps([shared, added]), encoding="utf-8")
    args = ["evtx-rules", "--case", str(case_path), "--rules", str(pack)]
    assert main(args) == 0
    second = json.loads(capsys.readouterr().out)
    assert second["stored"] == 1
    assert second["ruleset"]["sha256"] == second["rules_sha256"] != first["sha256"]
    assert second["ruleset"]["id"] == "evtx-sha256:" + second["rules_sha256"]
    assert hits()["test-added"]["data"]["ruleset"] == second["ruleset"]
    assert hits()["test-shared"] == original

    # Formatting and rule-file iteration order are not identity changes.
    pack.write_text(json.dumps([added, shared], indent=2), encoding="utf-8")
    assert main(args) == 0
    repeated = json.loads(capsys.readouterr().out)
    assert repeated["ruleset"] == second["ruleset"]
    assert repeated["stored"] == 0
    assert len(hits()) == 2

    audit = case_path / "audit.jsonl"
    assert verify(str(audit)).ok
    events = [json.loads(line)["event"] for line in audit.read_text(encoding="utf-8").splitlines()]
    assert [e["details"]["ruleset"] for e in events if e["action"] == "evtx_rules"] == [
        first, second["ruleset"], second["ruleset"],
    ]
    assert [e["details"]["evtx_ruleset"] for e in events if e["action"] == "scan_done"] == [first]
