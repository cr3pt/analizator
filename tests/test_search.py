# FILE: tests/test_search.py
import json
import os
import shutil
import subprocess

import pytest

from analizator.contracts.types import FileEntry
from analizator.detect import search as s
from analizator.worker.tasks.fs import TaskParamsError
from analizator.worker.tasks.fs import validate as validate_task


class FakeFs:
    def __init__(self, files):
        self.files = files

    def read(self, path, offset, size):
        return self.files[path][offset:offset + size]


def run(files, specs, max_hits=1000):
    errors: list[str] = []
    entries = [FileEntry(p, i, "file", len(d)) for i, (p, d) in enumerate(files.items())]
    return list(s.search_files(FakeFs(files), entries, s.validate(specs), errors, max_hits, 1 << 30)), errors


def test_text_utf8_utf16_case_and_regex():
    files = {"/a.txt": b"xx Password=hunter2 yy", "/w.dat": "..PASSWORD..".encode("utf-16-le"),
             "/b.bin": b"\x00card 4111-1111-1111-1111\x00"}
    hits, errors = run(files, [{"kind": "text", "value": "password", "ignore_case": True},
                               {"kind": "regex", "value": r"\b\d{4}(?:-\d{4}){3}\b"}])
    got = sorted((h.source_path, h.data["encoding"], h.data["offset"]) for h in hits)
    assert errors == [] and got == [("/a.txt", "utf-8", 3), ("/b.bin", "regex", 6), ("/w.dat", "utf-16-le", 4)]
    w = next(h for h in hits if h.source_path == "/w.dat")
    assert "PASSWORD" in w.data["context"] and w.data["length"] == 16


def test_matches_across_windows_are_found_once(monkeypatch):
    monkeypatch.setattr(s, "CHUNK", 64)
    monkeypatch.setattr(s, "OVERLAP", 16)
    data = b"." * 60 + b"NEEDLE" + b"." * 100 + b"NEEDLE" + b"." * 5
    hits, _ = run({"/f": data}, [{"kind": "text", "value": "NEEDLE"}])
    assert sorted(h.data["offset"] for h in hits if h.data["encoding"] == "utf-8") == [60, 166]


def test_limits_and_validation():
    hits, errors = run({"/a": b"x" * 500, "/b": b"x" * 500, "/c": b"x"}, [{"kind": "text", "value": "x"}], max_hits=150)
    assert len(hits) == 150 and sum(h.source_path == "/a" for h in hits) == s.MAX_PER_FILE
    assert any("limit of 150" in e for e in errors)
    for bad in ([], [{"kind": "glob", "value": "x"}], [{"kind": "text", "value": ""}],
                [{"kind": "text", "value": "x", "extra": 1}], [{"kind": "text", "value": "x"}] * 33):
        with pytest.raises(ValueError):
            s.validate(bad)
    with pytest.raises(ValueError, match="bad regex"):
        s.compile_patterns(s.validate([{"kind": "regex", "value": "("}]))
    with pytest.raises(TaskParamsError):
        validate_task({"op": "search", "size": 1, "patterns": [{"kind": "x", "value": "y"}]})
    with pytest.raises(TaskParamsError):
        validate_task({"op": "search", "size": 1, "patterns": [{"kind": "text", "value": "y"}], "max_hits": 0})


@pytest.mark.integration
@pytest.mark.skipif(shutil.which("mke2fs") is None, reason="e2fsprogs not installed")
def test_cli_search_in_worker_stores_hits(tmp_path, capsys):
    pytest.importorskip("pytsk3")
    from analizator.casedb import CaseDB
    from analizator.cli import main

    (tmp_path / "tree/home/anna").mkdir(parents=True)
    (tmp_path / "tree/home/anna/notes.txt").write_text("vpn password: Zima2026!\n")
    (tmp_path / "tree/home/anna/w.txt").write_bytes("secret Password".encode("utf-16-le"))
    img = tmp_path / "fs.img"
    subprocess.run(["mke2fs", "-q", "-t", "ext4", "-F", "-d", str(tmp_path / "tree"), str(img), "4M"],
                   check=True, capture_output=True)
    case = str(tmp_path / "c.noindex")
    assert main(["search", str(img), "--case", case, "--text", "password", "-i",
                 "--regex", r"Zima\d{4}", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    got = sorted((h["path"], h["encoding"]) for h in out["hits"])
    assert got == [("/home/anna/notes.txt", "regex"), ("/home/anna/notes.txt", "utf-8"),
                   ("/home/anna/w.txt", "utf-16-le")]
    assert len(CaseDB(os.path.join(case, "case.db")).artifacts("search_hit")) == 3
    actions = [json.loads(x)["event"]["action"] for x in open(os.path.join(case, "audit.jsonl"))]
    assert actions[-2:] == ["search_start", "search_done"]
