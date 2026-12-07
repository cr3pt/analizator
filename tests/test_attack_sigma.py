# FILE: tests/test_attack_sigma.py
import ast
import json
import os
import re
from pathlib import Path

import pytest

from analizator.cli import main
from analizator.commands import Case
from analizator.contracts.types import Artifact
from analizator.detect import attack, sigma

yaml = pytest.importorskip("yaml")
SRC = Path(__file__).resolve().parents[1] / "src" / "analizator"
EVIL = 'x"\n- injected: true \U0001f600\x00'


def art(kind, path, data, tags=(), module="detect.macho"):
    return {"module": module, "kind": kind, "source_path": path, "data": data, "attack": list(tags)}


def test_every_emitted_technique_is_in_catalogue():
    found = set()
    for f in SRC.rglob("*.py"):
        for node in ast.walk(ast.parse(f.read_text())):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and re.fullmatch(r"T1\d{3}(\.\d{3})?", node.value):
                found.add(node.value)
    assert found and found <= set(attack.TECHNIQUES)


def test_summarize_orders_by_tactic_and_counts():
    rows = attack.summarize([
        art("a", "/1", {"severity": "medium"}, ("T1557",)), art("b", "/2", {"severity": "high"}, ("T1543.001",)),
        art("c", "/3", {"severity": "info"}, ("T1543.001", "T1543.001")), art("d", "/4", {}, ("T9999",))])
    assert [r["id"] for r in rows] == ["T1543.001", "T1557", "T9999"]
    assert rows[0]["count"] == 2 and rows[0]["max_severity"] == "high" and rows[0]["examples"] == ["/2", "/3"]
    assert rows[2]["tactics"] == [] and "not in the offline" in rows[2]["name"]
    assert rows[0]["url"] == "https://attack.mitre.org/techniques/T1543/001/"


def test_sigma_export_valid_yaml_and_safe_quoting():
    arts = [
        art("macho_binary", "/Users/Shared/" + EVIL, {"severity": "high"}),
        art("macho_binary", "/opt/x", {"severity": "info"}),
        art("launchd_job", "/Library/LaunchDaemons/e.plist", {"severity": "high", "program": "/tmp/e"},
            ("T1543.004",), "detect.launchd"),
        art("file_hash_bad", "/b", {"severity": "high", "sha256": "ab" * 32}, (), "detect.hashlist"),
        art("login_hook", "/Library/Preferences/com.apple.loginwindow.plist",
            {"severity": "high", "command": "/Users/Shared/h.sh arg"}, ("T1037.002",), "macos.system"),
    ]
    text, n = sigma.export(arts, "case-1", 1_767_323_045 * 10**9)
    docs = list(yaml.safe_load_all(text))
    assert n == len(docs) == 5 and all(set(d) >= {"title", "id", "logsource", "detection", "level"} for d in docs)
    by = {(d["logsource"]["category"], d["title"].split()[1]): d for d in docs}
    macho = by[("process_creation", "macho_binary")]["detection"]["selection"]["Image"]
    assert macho == ["/Users/Shared/" + EVIL] and all(ord(c) < 128 for c in text)
    ld = by[("process_creation", "launchd_job")]
    assert ld["detection"]["selection"]["Image"] == ["/tmp/e"]
    assert ld["tags"] == ["attack.persistence", "attack.privilege_escalation", "attack.t1543.004"]
    assert by[("process_creation", "file_hash_bad")]["detection"]["selection"]["Hashes|contains"] == ["SHA256=" + "AB" * 32]
    assert by[("process_creation", "login_hook")]["detection"]["selection"]["Image"] == ["/Users/Shared/h.sh"]
    assert docs[0]["date"].isoformat() == "2026-01-02"
    assert sigma.export(arts, "case-1", 1_767_323_045 * 10**9)[0] == text  # deterministic ids


def test_cli_sigma_and_report_attack_section(tmp_path, capsys):
    path = str(tmp_path / "c.noindex")
    case = Case(path, "examiner-1", False)
    case.db.add_artifact(Artifact("detect.launchd", "launchd_job", "/Library/LaunchAgents/x.plist", None,
                                  {"severity": "high", "program": "/tmp/x"}, ("T1543.001",)))
    case.close()
    out = str(tmp_path / "rules.yml")
    assert main(["sigma", "--case", path, "--out", out]) == 0
    assert len(list(yaml.safe_load_all(open(out)))) == 2
    events = [json.loads(x)["event"] for x in open(os.path.join(path, "audit.jsonl"))]
    assert events[-1]["action"] == "sigma_export" and events[-1]["details"]["rules"] == 2
    assert main(["sigma", "--case", path, "--out", out]) == 1  # exists, no --force
    html = str(tmp_path / "r.html")
    assert main(["report", "--case", path, "--out", html]) == 0
    page = open(html, encoding="utf-8").read()
    assert "MITRE ATT&amp;CK" in page and "Create or Modify System Process: Launch Agent" in page
