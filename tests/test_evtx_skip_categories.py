"""Stable loader taxonomy is separate from prose, parser gaps and event coverage."""
import json
from pathlib import Path

from analizator.audit import verify
from analizator.cli import main
from analizator.commands import Case
from analizator.detect.evtx_rules import SKIP_SCHEMA_VERSION, Pack, load
from tests.test_sigma_chains import add


def rule(**overrides):
    return {"title": "Synthetic", "id": "test-rule",
            "detection": {"e": {"EventID": 42}, "condition": "e"}, **overrides}


def test_skip_categories_typed_and_independent_of_messages():
    pack = Pack()
    pack.add(rule(), "accepted")
    pack.add(rule(), "duplicate")
    pack.add(rule(enabled=False), "disabled")
    pack.add(rule(logsource={"product": "linux"}), "source")
    pack.add({"title": "bad"}, "bad_shape")
    pack.add(rule(detection={"e": {"EventID|madeup": 42}, "condition": "e"}), "feature")
    pack.add(rule(detection={"e": {"Channel|expand": "%synthetic_missing%"}, "condition": "e"}), "dependency")
    add(pack, "missing-reference", ["absent"])
    add(pack, "a", ["b"])
    add(pack, "b", ["a"])
    list(pack.match([]))
    assert pack.reason_codes() == {
        "a": "correlation_dependency", "b": "correlation_dependency", "bad_shape": "invalid_rule",
        "dependency": "dependency_unavailable", "disabled": "inactive_rule", "duplicate": "duplicate_rule", "feature": "unsupported_feature",
        "missing-reference": "correlation_dependency", "source": "unsupported_source",
    }
    assert pack.skipped_categories() == {
        "correlation_dependency": 3, "dependency_unavailable": 1, "duplicate_rule": 1, "inactive_rule": 1,
        "invalid_rule": 1, "unsupported_feature": 1, "unsupported_source": 1,
    }
    assert pack.counts["hayabusa_sigma"] == 1
    assert pack.skipped["duplicate"] == "duplicate rule"
    expected = pack.skipped_categories()
    pack.skipped["duplicate"] = "different human language"
    assert pack.skipped_categories() == expected
    assert len(pack.skipped) == sum(expected.values())


def test_bad_files_and_unreadable_inputs_have_separate_codes(tmp_path, monkeypatch):
    (tmp_path / "syntax.json").write_text("[")
    large = tmp_path / "large.yml"
    large.write_bytes(bytes((1 << 20) + 1))
    failed = tmp_path / "unreadable.yml"
    failed.touch()
    original = Path.read_text

    def read(path, *args, **kwargs):
        if path == failed:
            raise OSError("varied OS detail")
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", read)
    pack = load(str(tmp_path))
    assert pack.reason_codes() == {
        "large.yml": "resource_limit", "syntax.json": "invalid_file_format", "unreadable.yml": "input_unreadable",
    }


def test_rule_summary_audit_and_opt_in_legacy_reason_map(tmp_path, capsys):
    source = tmp_path / "rules"
    source.mkdir()
    (source / "pack.json").write_text(json.dumps([rule(), rule(enabled=False)]))
    case = tmp_path / "test.noindex"
    Case(str(case), None, False).close()
    args = ["evtx-rules", "--case", str(case), "--rules", str(source)]
    assert main(args) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["skipped_categories_schema"] == SKIP_SCHEMA_VERSION == 1
    assert summary["skipped"] == 1
    assert summary["skipped_categories"] == {"inactive_rule": 1}
    assert "reasons" not in summary and "reason_codes" not in summary
    assert main([*args, "--show-skipped"]) == 0
    expanded = json.loads(capsys.readouterr().out)
    assert expanded["skipped_categories"] == summary["skipped_categories"]
    assert expanded["reason_codes"] == {"pack.json#2": "inactive_rule"}
    assert expanded["reasons"] == {"pack.json#2": "inactive rule"}
    audit = case / "audit.jsonl"
    assert verify(str(audit)).ok
    entry = json.loads(audit.read_text().splitlines()[-1])["event"]
    assert entry["details"]["skipped_categories"] == summary["skipped_categories"]
    assert "reason_codes" not in entry["details"]



def test_scan_summary_keeps_rule_load_skips_separate_from_scan_warnings(tmp_path, monkeypatch, capsys):
    from analizator import commands_fs
    from tests.test_multihost_case import _fixture_backend, fixture_evtx

    path = tmp_path / "synthetic.evtx"
    path.write_bytes(fixture_evtx("TEST", "Security", 1, [(1_800_000_000 * 10_000_000, 42, {})]))
    pack = tmp_path / "pack.json"
    pack.write_text(json.dumps([rule(), rule(enabled=False)]))
    monkeypatch.setattr(commands_fs, "opened", _fixture_backend)
    monkeypatch.setattr(commands_fs, "USE_WORKER", False)
    flags = [f"--no-{name}" for _, name in commands_fs.SCAN_DETECTORS if name != "evtx"]
    case = tmp_path / "test.noindex"
    assert main(["scan", str(path), "--case", str(case), "--evtx-rules", str(pack), "--json", *flags]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["status"] == "partial"
    assert summary["evtx_rule_skips"] == {"schema": 1, "categories": {"inactive_rule": 1}}
    assert summary["artifacts"]["evtx_rules"] == 1
    audit = case / "audit.jsonl"
    assert verify(str(audit)).ok
    entry = json.loads(audit.read_text().splitlines()[-1])["event"]
    assert entry["action"] == "scan_done"
    assert entry["details"]["evtx_rule_skips"] == summary["evtx_rule_skips"]
