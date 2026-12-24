"""CLI preview shares import decisions without opening a writable case."""
import json
import sqlite3

from analizator.cli import main
from analizator.commands import Case
from analizator.contracts.types import Artifact

RULE = {"RuleTitle": "Synthetic", "RuleID": "3da65ebf-e79c-4f20-a435-78392a8ec49e",
        "Computer": "PC", "Channel": "Sec", "EventID": 4625, "RecordID": 44}


def _case(tmp_path):
    path = tmp_path / "test # pct%.noindex"  # Exercise SQLite URI escaping.
    case = Case(str(path), "exam", False)
    try:
        case.db.add_artifact(Artifact("windows.evtx", "evtx_event", "Security.evtx", 13, {
            "computer": "PC", "channel": "Security", "event_id": 4625, "record_id": 44,
        }))
    finally:
        case.close()
    return path


def _snapshot(path):
    return {p.name: (p.stat().st_mode, p.stat().st_mtime_ns, p.read_bytes())
            for p in path.iterdir() if p.is_file()}


def _args(case, export):
    return ["import-detections", "--case", str(case), "--engine", "hayabusa", "--input", str(export), "--json"]


def test_preview_is_read_only_and_predicts_import(tmp_path, capsys):
    case = _case(tmp_path)
    export = tmp_path / "detections.json"
    export.write_text(json.dumps([RULE, [], dict(RULE, RuleTitle=" ")]), encoding="utf-8")
    initial = _snapshot(case)
    argv = _args(case, export)
    assert main([*argv, "--preview"]) == 0
    preview = json.loads(capsys.readouterr().out)
    assert preview["preview"] is True and preview["stored"] == 0 and preview["would_store"] == 1
    assert preview["found"] == preview["linked"] == 1
    assert preview["skipped_rows"] == 2
    assert preview["skipped_reasons"] == {"not_an_object": 1, "missing_rule_title": 1}
    assert _snapshot(case) == initial

    assert main(argv) == 0
    imported = json.loads(capsys.readouterr().out)
    assert imported["stored"] == preview["would_store"]
    assert {k: preview[k] for k in imported if k != "stored"} == {k: v for k, v in imported.items() if k != "stored"}
    after_import = _snapshot(case)
    assert main([*argv, "--preview"]) == 0
    repeated = json.loads(capsys.readouterr().out)
    assert repeated["duplicates_exact"] == 1 and repeated["would_store"] == 0
    assert _snapshot(case) == after_import


def test_preview_does_not_migrate_or_append_when_audit_is_broken(tmp_path, capsys):
    case = _case(tmp_path)
    with sqlite3.connect(case / "case.db") as db:
        db.execute("DROP TABLE known_files")
        db.execute("PRAGMA user_version = 2")
    db.close()
    with (case / "audit.jsonl").open("ab") as log:
        log.write(b"broken\n")
    export = tmp_path / "detections.json"
    export.write_text(json.dumps([RULE]), encoding="utf-8")
    initial = _snapshot(case)
    assert main([*_args(case, export), "--preview"]) == 3
    preview = json.loads(capsys.readouterr().out)
    assert preview["found"] == preview["linked"] == 1
    assert preview["would_store"] == 0 and preview["audit_ok"] is False
    assert _snapshot(case) == initial


def test_preview_reports_empty_supported_set_without_changing_normal_import(tmp_path, capsys):
    case = _case(tmp_path)
    export = tmp_path / "detections.json"
    export.write_text("[{}]", encoding="utf-8")
    initial = _snapshot(case)
    argv = _args(case, export)
    assert main([*argv, "--preview"]) == 0
    preview = json.loads(capsys.readouterr().out)
    assert preview["found"] == preview["linked"] == preview["would_store"] == 0
    assert preview["skipped_reasons"] == {"missing_rule_title": 1}
    assert _snapshot(case) == initial
    assert main(argv) == 1
    assert "no supported detections" in capsys.readouterr().err


def test_preview_refuses_wal_case_without_creating_sidecars(tmp_path, capsys):
    case = _case(tmp_path)
    with sqlite3.connect(case / "case.db") as db:
        assert db.execute("PRAGMA journal_mode = WAL").fetchone()[0] == "wal"
    db.close()
    initial = _snapshot(case)
    assert not any(name.endswith(("-wal", "-shm")) for name in initial)
    export = tmp_path / "detections.json"
    export.write_text(json.dumps([RULE]), encoding="utf-8")
    assert main([*_args(case, export), "--preview"]) == 1
    assert "rollback-journal" in capsys.readouterr().err
    assert _snapshot(case) == initial


def test_preview_never_initializes_a_missing_case(tmp_path, capsys):
    export = tmp_path / "detections.json"
    export.write_text(json.dumps([RULE]), encoding="utf-8")
    missing = tmp_path / "missing.noindex"
    assert main([*_args(missing, export), "--preview"]) == 1
    assert "case.db" in capsys.readouterr().err
    assert not missing.exists()
