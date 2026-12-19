import json
import os
import struct

import pytest

from analizator import commands_fs
from analizator.audit import verify
from analizator.cli import main
from analizator.contracts.types import FileEntry
from analizator.detect.hashlist import HashDB

NS = 1_000_000_000
MD5_ABC = "900150983cd24fb0d6963f7d28e17f72"
TREE = {
    "/Library": ("dir", b"", 1 * NS, True),
    "/Library/LaunchAgents": ("dir", b"", 1 * NS, True),
    "/Library/LaunchAgents/evil.plist": ("file", b"<plist/>", 2 * NS, True),
    "/docs": ("dir", b"", 1 * NS, True),
    # minimal PE: MZ + e_lfanew (0x3C) pointing at 0x80
    "/docs/report.pdf": ("file", b"MZ" + bytes(58) + (0x80).to_bytes(4, "little") + bytes(64),
                         3 * NS, True),
    "/readme.txt": ("file", b"hello", 4 * NS, True),
    "/bad.bin": ("file", b"abc", 5 * NS, True),
    "/gone.txt": ("file", b"x", 6 * NS, False),
    "/evil\x1b[31mname": ("file", b"zz", 7 * NS, True),
}


class FakeFs:
    fs_type = "fake"

    def __init__(self):
        self.errors = ["cannot open directory /secret\x1b[0m: boom"]

    def _entry(self, p):
        kind, data, ts, alloc = TREE[p]
        return FileEntry(p, hash(p) % 1000, kind, len(data), alloc, mtime_ns=ts, btime_ns=ts)

    def walk(self, path="/"):
        base = path.rstrip("/")
        kids = sorted(p for p in TREE if p.rsplit("/", 1)[0] == base)
        for p in kids:
            yield self._entry(p)
        for p in kids:
            if TREE[p][0] == "dir" and TREE[p][3]:
                yield from self.walk(p)

    def read(self, path, offset, size):
        return TREE[path][1][offset : offset + size]

    def stat(self, path):
        return self._entry(path)


@pytest.fixture
def factory(monkeypatch):
    calls = []

    def fake(img, part):
        calls.append(part)
        return FakeFs()

    monkeypatch.setattr(commands_fs, "FS_FACTORY", fake)
    monkeypatch.setattr(commands_fs, "USE_WORKER", False)  # FakeFs lives in this process
    return calls


@pytest.fixture
def blank(tmp_path):
    p = tmp_path / "blank.dd"
    p.write_bytes(bytes(64 * 512))
    return str(p)


@pytest.fixture
def mbr(tmp_path):
    p = tmp_path / "mbr.dd"
    data = bytearray(64 * 512)
    data[446 + 4] = 0x83
    struct.pack_into("<II", data, 446 + 8, 8, 16)
    data[510:512] = b"\x55\xaa"
    p.write_bytes(bytes(data))
    return str(p)


def paths(out):
    return [json.loads(x)["path"] for x in out.strip().splitlines()]


def test_ls_children_only_then_recursive_and_subdir(blank, factory, capsys):
    assert main(["ls", blank, "--json"]) == 0
    got = paths(capsys.readouterr().out)
    assert "/Library" in got and "/readme.txt" in got and "/docs/report.pdf" not in got
    assert main(["ls", blank, "--json", "-r"]) == 0
    assert "/docs/report.pdf" in paths(capsys.readouterr().out)
    assert main(["ls", blank, "--json", "--path", "/docs/"]) == 0
    assert paths(capsys.readouterr().out) == ["/docs/report.pdf"]
    assert factory[0].index == 0 and factory[0].length == 64 * 512


def test_ls_text_marks_deleted_and_neutralises_escapes(blank, factory, capsys):
    assert main(["ls", blank, "--tz", "Europe/Warsaw"]) == 0
    cap = capsys.readouterr()
    assert "\x1b" not in cap.out and "\x1b" not in cap.err
    assert "\\u001b" in cap.out and "\\u001b" in cap.err
    gone = [x for x in cap.out.splitlines() if x.endswith("/gone.txt")][0]
    assert gone.startswith("f*") and "1970-01-01T01:00:06.000000000+01:00" in gone


def test_partition_selection(mbr, blank, factory, capsys):
    assert main(["ls", mbr]) == 1
    assert "available: 1" in capsys.readouterr().err
    assert main(["ls", mbr, "--partition", "9"]) == 1
    assert main(["ls", blank, "--partition", "1"]) == 1
    assert "no partition table" in capsys.readouterr().err
    assert main(["ls", mbr, "--partition", "1"]) == 0
    assert factory[-1].offset == 8 * 512 and factory[-1].scheme == "mbr"


def test_bad_tz_and_missing_pytsk3_or_fs_are_errors_not_tracebacks(blank, mbr, monkeypatch, capsys):
    assert main(["ls", blank, "--tz", "Nope/Zone"]) == 1
    assert "unknown time zone" in capsys.readouterr().err
    monkeypatch.undo()
    assert main(["ls", blank]) == 1
    assert capsys.readouterr().err.startswith("error:")


def test_scan_stores_artifacts_and_audit_links_evidence_hash(blank, factory, tmp_path, capsys):
    case = str(tmp_path / "case.noindex")
    hdb = str(tmp_path / "h.db")
    db = HashDB(hdb)
    db.import_lines("ioc", "bad", [f"{MD5_ABC} evil"])
    db.close()
    assert main(["hash", blank, "--case", case]) == 0
    capsys.readouterr()
    assert main(["scan", blank, "--case", case, "--hashdb", hdb, "--json"]) == 0
    cap = capsys.readouterr()
    out = json.loads(cap.out)
    assert out["artifacts"] == {"signatures": 1, "launchd": 1, "hashes": 1}
    # high: PE disguised as .pdf + IOC hash; medium: unparsable plist in LaunchAgents
    assert out["by_severity"] == {"high": 2, "medium": 1} and out["errors"] == 1 and out["fs_type"] == "fake"
    assert "\x1b" not in cap.err
    from analizator.casedb import CaseDB
    rows = CaseDB(os.path.join(case, "case.db")).artifacts()
    assert {r["kind"] for r in rows} == {"extension_mismatch", "launchd_plist_unparseable", "ioc_hash_match"}
    assert [r["source_path"] for r in rows if r["kind"] == "ioc_hash_match"] == ["/bad.bin"]
    path = os.path.join(case, "audit.jsonl")
    ev = [json.loads(x)["event"] for x in open(path)]
    assert [e["action"] for e in ev] == ["hash_start", "hash_done", "scan_start", "scan_done"]
    assert ev[2]["sha256"] == ev[1]["sha256"] and ev[2]["details"]["detectors"] == ["signatures", "launchd", "quarantine", "tcc", "dsstore", "macho", "profiles", "btm", "system", "fsevents", "knowledgec", "biome", "unifiedlog", "browsers", "messages", "notes", "keychain", "spotlight", "authlog", "journal", "shellhistory", "cron", "trash", "mft", "usnjrnl", "logfile", "recyclebin", "pagefile", "ntfsindex", "webstorage", "mail", "apfsmeta", "evtx", "winactivity", "syslog", "logins", "packages", "minidump", "mysql", "hashes"]
    assert ev[3]["details"]["artifacts"]["hashes"] == 1 and verify(path).ok


def test_scan_requires_case_hashdb_and_detectors(blank, factory, tmp_path, capsys):
    assert main(["scan", blank]) == 1
    assert "--case is required" in capsys.readouterr().err
    missing = str(tmp_path / "nope.db")
    assert main(["scan", blank, "--case", str(tmp_path / "c.noindex"), "--hashdb", missing]) == 1
    assert not os.path.exists(missing)
    case = str(tmp_path / "c2.noindex")
    assert main(["scan", blank, "--case", case, "--no-signatures", "--no-launchd",
                 "--no-quarantine", "--no-tcc", "--no-dsstore", "--no-macho", "--no-profiles",
                 "--no-btm", "--no-system", "--no-fsevents", "--no-knowledgec", "--no-biome",
                 "--no-unifiedlog", "--no-browsers", "--no-messages", "--no-notes", "--no-keychain", "--no-spotlight",
                 "--no-authlog", "--no-journal", "--no-shellhistory", "--no-cron", "--no-trash",
                 "--no-mft", "--no-usnjrnl", "--no-logfile", "--no-recyclebin", "--no-pagefile", "--no-ntfsindex", "--no-webstorage", "--no-mail", "--no-apfsmeta", "--no-evtx", "--no-winactivity", "--no-syslog", "--no-logins", "--no-packages", "--no-minidump", "--no-mysql"]) == 1
    actions = [json.loads(x)["event"]["action"] for x in open(os.path.join(case, "audit.jsonl"))]
    assert actions == ["scan_failed"]


def test_scan_text_summary_and_detector_toggles(blank, factory, tmp_path, capsys):
    case = str(tmp_path / "c.noindex")
    assert main(["scan", blank, "--case", case, "--no-launchd"]) == 0
    out = capsys.readouterr().out
    assert "artifacts=1" in out and "signatures: 1" in out and "launchd" not in out


def test_timeline_csv_json_force_tz_and_audit(blank, factory, tmp_path, capsys):
    case = str(tmp_path / "c.noindex")
    main(["scan", blank, "--case", case])
    capsys.readouterr()
    assert main(["timeline", blank, "--case", case, "--tz", "Europe/Warsaw"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == "timestamp,macb,source,kind,path,detail"
    assert any(",fs,macb,/readme.txt," in x and x.startswith("1970-01-01T01:00:04") for x in lines)
    assert any(",detect.signature,extension_mismatch,/docs/report.pdf," in x for x in lines)
    stamps = [x.split(",")[0] for x in lines[1:]]
    assert stamps == sorted(stamps)
    out = os.path.join(case, "t.json")
    assert main(["timeline", blank, "--case", case, "--format", "json", "--out", out]) == 0
    rows = json.load(open(out))
    assert rows[0]["timestamp"].endswith("Z") and {r["source"] for r in rows} >= {"fs", "detect.launchd"}
    assert main(["timeline", blank, "--out", out]) == 1
    assert "exists" in capsys.readouterr().err.lower()
    assert main(["timeline", blank, "--out", out, "--force"]) == 0
    assert "macb" in open(out).read()
    actions = [json.loads(x)["event"]["action"] for x in open(os.path.join(case, "audit.jsonl"))]
    assert actions.count("timeline_export") == 2 and verify(os.path.join(case, "audit.jsonl")).ok


def test_timeline_without_case_and_with_missing_case(blank, factory, tmp_path, capsys):
    assert main(["timeline", blank]) == 0
    assert "detect." not in capsys.readouterr().out
    assert main(["timeline", blank, "--case", str(tmp_path / "ghost")]) == 1
    assert not (tmp_path / "ghost").exists()
