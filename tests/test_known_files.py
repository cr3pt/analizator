# FILE: tests/test_known_files.py
"""Known-good (NSRL) files: recorded by `scan --hashdb`, hidden by `ls`/`timeline --hide-known`."""
import json
import os
import sqlite3

from analizator.cli import main
from analizator.detect.hashlist import HashDB
from analizator.known import Scope, read_known
from tests.test_cli_fs import MD5_ABC, blank, factory, paths  # noqa: F401 - pytest fixtures

MD5_HELLO = "5d41402abc4b2a76b9719d911017c592"  # /readme.txt


def _hashdb(tmp_path, good_bad_too=False):
    path = str(tmp_path / "nsrl.db")
    db = HashDB(path)
    db.import_lines("nsrl", "good", [f"{MD5_HELLO} readme", f"{MD5_ABC} abc"])
    db.import_lines("ioc", "bad", [f"{MD5_ABC} evil"] if good_bad_too else [])
    db.close()
    return path


def test_scan_records_only_good_files_and_ls_hides_them(blank, factory, tmp_path, capsys):  # noqa: F811
    case = str(tmp_path / "c.noindex")
    hdb = _hashdb(tmp_path, good_bad_too=True)
    assert main(["scan", blank, "--case", case, "--hashdb", hdb, "--json", "--no-signatures"]) == 0
    out = json.loads(capsys.readouterr().out)
    # /bad.bin is on NSRL AND on an IOC list: reported, never hidden
    assert out["known_files"] == 1 and out["artifacts"]["hashes"] == 1
    assert read_known(case, Scope.of(blank, 0)) == {"/readme.txt"}
    assert read_known(case, Scope.of(blank, 0, volume=1)) == set()
    ev = [json.loads(x)["event"] for x in open(os.path.join(case, "audit.jsonl"))]
    assert ev[-1]["action"] == "scan_done" and ev[-1]["details"]["known_files"] == 1

    assert main(["ls", blank, "-r", "--json", "--case", case, "--hide-known"]) == 0
    cap = capsys.readouterr()
    got = paths(cap.out)
    assert "/readme.txt" not in got and "/bad.bin" in got and "/docs/report.pdf" in got
    assert "hiding 1 known files" in cap.err
    assert main(["ls", blank, "-r", "--json", "--case", case]) == 0
    assert "/readme.txt" in paths(capsys.readouterr().out)
    con = sqlite3.connect(os.path.join(case, "case.db"))
    assert con.execute("SELECT lists FROM known_files").fetchone()[0] == '["nsrl"]'


def test_rescan_replaces_known_and_timeline_hides_fs_events(blank, factory, tmp_path, capsys):  # noqa: F811
    case = str(tmp_path / "c.noindex")
    hdb = _hashdb(tmp_path)
    assert main(["scan", blank, "--case", case, "--hashdb", hdb]) == 0
    assert "known files (NSRL/known-good, hidden by --hide-known): 2" in capsys.readouterr().out
    assert read_known(case, Scope.of(blank, 0)) == {"/readme.txt", "/bad.bin"}
    empty = str(tmp_path / "empty.db")
    HashDB(empty).close()
    assert main(["scan", blank, "--case", case, "--hashdb", empty]) == 0
    assert read_known(case, Scope.of(blank, 0)) == set()
    assert main(["scan", blank, "--case", case, "--hashdb", hdb]) == 0
    capsys.readouterr()

    assert main(["timeline", blank, "--case", case, "--hide-known", "--format", "json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    fs_paths = {r["path"] for r in rows if r["source"] == "fs"}
    assert "/readme.txt" not in fs_paths and "/bad.bin" not in fs_paths and "/docs/report.pdf" in fs_paths
    assert main(["timeline", blank, "--case", case, "--format", "json"]) == 0
    assert "/readme.txt" in {r["path"] for r in json.loads(capsys.readouterr().out)}
    ev = [json.loads(x)["event"] for x in open(os.path.join(case, "audit.jsonl"))]
    assert [e["details"].get("known_hidden") for e in ev if e["action"] == "timeline_export"] == [2, None]


def test_hide_known_needs_a_case_and_old_cases_hide_nothing(blank, factory, tmp_path, capsys):  # noqa: F811
    assert main(["ls", blank, "--hide-known"]) == 1
    assert main(["timeline", blank, "--hide-known"]) == 1
    assert capsys.readouterr().err.count("--hide-known needs --case") == 2
    case = tmp_path / "old.noindex"
    case.mkdir()
    con = sqlite3.connect(case / "case.db")
    con.execute("CREATE TABLE evidence (id INTEGER)")
    con.close()
    assert read_known(case, Scope.of(blank, 0)) == set()
