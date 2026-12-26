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
    assert ev[2]["sha256"] == ev[1]["sha256"] and ev[2]["details"]["detectors"] == ["signatures", "launchd", "quarantine", "tcc", "dsstore", "macho", "profiles", "btm", "system", "fsevents", "knowledgec", "biome", "unifiedlog", "browsers", "messages", "notes", "keychain", "spotlight", "authlog", "journal", "shellhistory", "cron", "trash", "mft", "usnjrnl", "logfile", "recyclebin", "pagefile", "ntfsindex", "webstorage", "mail", "apfsmeta", "evtx", "winactivity", "syslog", "logins", "packages", "minidump", "mysql", "ransomware", "hashes"]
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
                 "--no-mft", "--no-usnjrnl", "--no-logfile", "--no-recyclebin", "--no-pagefile", "--no-ntfsindex", "--no-webstorage", "--no-mail", "--no-apfsmeta", "--no-evtx", "--no-winactivity", "--no-syslog", "--no-logins", "--no-packages", "--no-minidump", "--no-mysql", "--no-ransomware"]) == 1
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
    assert lines[0] == (
        "timestamp,macb,source,kind,path,detail,timestamp_utc,source_time,source_time_utc,source_zone_status,"
        "timestamp_basis,timestamp_precision_ns,source_precision_ns,evtx_record_status"
    )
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


def test_timeline_preserves_original_clock_separately_from_view_zone(blank, tmp_path, capsys, monkeypatch):
    from analizator.commands import Case
    from analizator.contracts.types import Artifact
    from analizator.gui.casedata import CaseView
    from analizator.gui.i18n import language, set_language
    from tests.test_multihost_case import _fixture_backend

    monkeypatch.setattr(commands_fs, "opened", _fixture_backend)
    path = str(tmp_path / "source-clock.noindex")
    case = Case(path, "fictional examiner", False)
    try:
        # The imported clock and the linked EVTX clock intentionally differ.
        case.db.add_artifact(Artifact("detect.external", "external_detection", "explicit.json", 10**9, {
            "source_time": "1970-01-01T02:00:02.123456789+02:00", "artifact_id": 1,
        }))
        case.db.add_artifact(Artifact("detect.external", "external_detection", "unknown.json", 2 * 10**9, {
            "source_time": "1970-01-01T02:00:03",
        }))
        case.db.add_artifact(Artifact("linux.syslog", "syslog_entry", "legacy.log", 3 * 10**9, {}))
        case.db.add_artifact(Artifact("linux.syslog", "syslog_entry", "classic.log", None, {
            "source_time": "Jan  1 04:00:05", "source_year_hint": 1970, "source_precision_ns": 10**9,
        }))
    finally:
        case.close()

    argv = ["timeline", blank, "--case", path, "--format", "json"]
    for zone, view_offset in (("Europe/Warsaw", "+01:00"), ("America/New_York", "-05:00")):
        assert main([*argv, "--tz", zone]) == 0
        rows = {r["path"]: r for r in json.loads(capsys.readouterr().out)}
        explicit = rows["explicit.json"]
        assert explicit["timestamp"].endswith(view_offset)
        assert explicit["timestamp_utc"] == "1970-01-01T00:00:01.000000000Z"
        assert explicit["source_time_utc"] == "1970-01-01T00:00:02.123456789Z"
        assert explicit["source_time"] == "1970-01-01T02:00:02.123456789+02:00"
        assert explicit["source_zone_status"] == "explicit_offset"
        assert explicit["timestamp_basis"] == "linked_evtx" and explicit["timestamp_precision_ns"] is None
        assert explicit["source_precision_ns"] == 1
        assert rows["unknown.json"]["source_zone_status"] == "unknown"
        assert rows["unknown.json"]["source_time_utc"] is None
        assert not {"legacy.log", "classic.log"} & rows.keys()

    previous = language()
    set_language("pl")
    try:
        artifacts = {r["path"]: r for r in CaseView(path).artifacts("Europe/Warsaw")}
    finally:
        set_language(previous)
    assert artifacts["classic.log"]["time"] == ""
    assert artifacts["classic.log"]["source_time"] == "Jan  1 04:00:05"
    assert artifacts["classic.log"]["source_zone_status"] == "Nieznana strefa"
    assert artifacts["legacy.log"]["ts_ns"] is None


def test_scan_records_ransomware_possibility_and_honors_opt_out(blank, factory, tmp_path, capsys, monkeypatch):
    from analizator.casedb import CaseDB
    from analizator.imageio.raw import RawImage
    from analizator.partitions import scan

    # The source is a zero-filled fixture; the fake file system uses only TREE.
    monkeypatch.setattr(commands_fs, "open_evidence", lambda path, **_kwargs: RawImage(path))
    monkeypatch.setattr(commands_fs, "scan_partitions", lambda image, _sandbox: scan(image))

    note = "/docs/HOW_TO_RECOVER_FILES.txt"
    monkeypatch.setitem(TREE, note, ("file", b"Your files were encrypted. Pay to decrypt.", 8 * NS, True))
    for path in ("/docs/a.jpg.locked", "/docs/b.pdf.locked", "/docs/c.docx.locked"):
        monkeypatch.setitem(TREE, path, ("file", b"fixture", 8 * NS, True))
    for enabled in (True, False):
        case = tmp_path / f"case-{enabled}.noindex"
        args = [] if enabled else ["--no-ransomware"]
        assert main(["scan", blank, "--case", str(case), "--json", *args]) == 0
        counts = json.loads(capsys.readouterr().out)["artifacts"]
        assert counts.get("ransomware", 0) == int(enabled)
        db = CaseDB(str(case / "case.db"))
        try:
            rows = [r for r in db.artifacts() if r["module"] == "detect.ransomware"]
            assert [(r["source_path"], r["kind"]) for r in rows] == (
                [(note, "possible_ransomware_impact")] if enabled else []
            )
        finally:
            db.close()
