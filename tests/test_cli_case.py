# FILE: tests/test_cli_case.py
import json

from test_report import make_case

from analizator.audit import verify
from analizator.casedb import CaseDB
from analizator.cli import main


def test_note_tag_bookmark_roundtrip_and_audit(tmp_path, capsys):
    case = make_case(tmp_path)
    base = ["--case", case, "--examiner", "ex2"]
    assert main(["note", *base, "--artifact", "2", "mismatch is benign"]) == 0
    assert main(["note", *base, "--evidence", "1", "--file", "/Users/a/x.dmg", "downloaded"]) == 0
    assert main(["tag", *base, "--artifact", "1", "suspicious"]) == 0
    assert main(["tag", *base, "--evidence", "1", "suspicious"]) == 0
    assert main(["tag", *base, "--evidence", "1", "suspicious", "--remove"]) == 0
    assert main(["bookmark", *base, "--evidence", "1", "/Users/a/x.dmg", "--comment", "payload"]) == 0
    capsys.readouterr()
    assert main(["annotations", "--case", case, "--json"]) == 0
    ann = json.loads(capsys.readouterr().out)
    assert [(n["target_type"], n["target"], n["author"]) for n in ann["notes"]][1:] == [
        ("artifact", "2", "ex2"), ("file", "1:/Users/a/x.dmg", "ex2")]
    assert ann["tags"] == [{"name": "suspicious", "target_type": "artifact", "target": "1"}]
    assert ann["bookmarks"][0]["path"] == "/Users/a/x.dmg"
    res = verify(f"{case}/audit.jsonl")
    assert res.ok
    actions = [json.loads(line)["event"]["action"] for line in open(f"{case}/audit.jsonl")]
    assert actions[-6:] == ["note_added", "note_added", "tag_added", "tag_added", "tag_removed", "bookmark_added"]


def test_rejects_missing_targets_and_bad_text(tmp_path, capsys):
    case = make_case(tmp_path)
    base = ["--case", case]
    assert main(["note", *base, "--artifact", "99", "x"]) == 1
    assert main(["note", *base, "--evidence", "7", "x"]) == 1
    assert main(["note", *base, "--evidence", "1", "--file", "rel/path", "x"]) == 1
    assert main(["note", *base, "--artifact", "1", "--file", "/a", "x"]) == 1
    assert main(["note", *base, "--artifact", "1", "   "]) == 1
    assert main(["tag", *base, "--artifact", "1", "a\x1bb"]) == 1
    assert main(["tag", *base, "--artifact", "1", "x" * 65]) == 1
    assert main(["bookmark", *base, "--evidence", "3", "/a"]) == 1
    assert main(["note", "--artifact", "1", "x"]) == 1
    db = CaseDB(f"{case}/case.db")
    assert len(db.all_notes()) == 1 and db.all_tags() == [] and db.list_bookmarks() == []
    db.close()


def test_refuses_to_modify_case_with_broken_audit(tmp_path):
    case = make_case(tmp_path)
    with open(f"{case}/audit.jsonl", "a") as fh:
        fh.write('{"event": {"action": "forged"}, "hash": "00"}\n')
    assert main(["note", "--case", case, "--artifact", "1", "x"]) == 1
    db = CaseDB(f"{case}/case.db")
    assert len(db.all_notes()) == 1
    db.close()


def test_report_lists_tags(tmp_path):
    case = make_case(tmp_path)
    assert main(["tag", "--case", case, "--artifact", "2", "needs-review"]) == 0
    out = str(tmp_path / "r.html")
    assert main(["report", "--case", case, "--out", out]) == 0
    page = open(out, encoding="utf-8").read()
    tags = page[page.index("<h2>Tags"):page.index("<h2>Bookmarks")]
    assert "needs-review" in tags and "artifact:2" in tags
