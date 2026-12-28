"""DEEP SEARCH uses the verified standard-scan scope and the existing case output."""
import json
import sqlite3
import struct
from contextlib import closing, nullcontext
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from journal_build import build

from analizator import commands_fs
from analizator.case_scans import ScanRun, deep_covered, read
from analizator.casedb import CaseDB
from analizator.cli import main
from analizator.contracts.types import FileEntry, Partition
from analizator.fsbackend import InProcessFs
from analizator.gui.finding_scope import finding_stage
from analizator.plugins.standard.browsers import DEEP_MODULE
from analizator.plugins.standard.deep_formats import REGISTRY_MODULE, scan_deep_formats
from analizator.worker.tasks.scan_index import candidate
from tests.test_multihost_case import EPOCH, fixture_evtx

NORMAL = "/Users/demo/AppData/Local/Google/Chrome/User Data/Default/History"
COPIED = "/misc/report.unknown"
FIREFOX = "/external/different-name"
SAFARI = "/copy/renamed.plist"
UNRELATED = "/misc/history.sqlite"
OFFICE = "/misc/logo.jpg"
DELETED = "/misc/deleted.db"
NORMAL_EVTX = "/backup/Security.evtx"
RENAMED_EVTX = "/backup/office.dat"
NORMAL_REGISTRY = "/Windows/System32/config/SOFTWARE"
REGISTRY_BACKUP = "/backup/settings.bin"
NORMAL_JOURNAL = "/var/log/journal/host/system.journal"
COPY_JOURNAL = "/archive/os-logs.dat"

CHROMIUM = """
    CREATE TABLE urls (id INTEGER, url TEXT, title TEXT);
    CREATE TABLE visits (url INTEGER, visit_time INTEGER);
    INSERT INTO urls VALUES (1, 'https://example.test/visited', 'Example');
    INSERT INTO visits VALUES (1, 13437580800000000);
    CREATE TABLE downloads (id INTEGER, target_path TEXT, start_time INTEGER);
    INSERT INTO downloads VALUES (1, '/downloads/cv.zip', 13437580800000000);
"""
SYNTHETIC_FIREFOX = """
    CREATE TABLE moz_places (id INTEGER, url TEXT);
    CREATE TABLE moz_historyvisits (place_id INTEGER, visit_date INTEGER);
    INSERT INTO moz_places VALUES (1, 'https://example.test/firefox');
    INSERT INTO moz_historyvisits VALUES (1, 1712345000000000);
"""
SYNTHETIC_SAFARI = """
    CREATE TABLE history_items (id INTEGER, url TEXT);
    CREATE TABLE history_visits (history_item INTEGER, visit_time INTEGER);
    INSERT INTO history_items VALUES (1, 'https://example.test/safari');
    INSERT INTO history_visits VALUES (1, 700000000);
"""


def database(sql):
    with closing(sqlite3.connect(":memory:")) as con:
        con.executescript(sql)
        return con.serialize()


def registry_backup(name=b"FixtureRoot"):
    blob = bytearray(8192)
    blob[:4] = b"regf"
    struct.pack_into("<II", blob, 36, 32, 4096)
    blob[4096:4100] = b"hbin"
    struct.pack_into("<I", blob, 4104, 4096)
    root = 4096 + 32
    struct.pack_into("<i", blob, root, -96)
    blob[root + 4:root + 8] = b"nk\x20\x00"
    struct.pack_into("<H", blob, root + 4 + 72, len(name))
    blob[root + 4 + 76:root + 4 + 76 + len(name)] = name
    return bytes(blob)


class Volume:
    fs_type = "ntfs"

    def __init__(self):
        self.data = {
            NORMAL: database(CHROMIUM), COPIED: database(CHROMIUM),
            FIREFOX: database(SYNTHETIC_FIREFOX), SAFARI: database(SYNTHETIC_SAFARI),
            UNRELATED: database("CREATE TABLE downloads(id, target_path, start_time);"),
            OFFICE: b"not a database" * 100, DELETED: database(CHROMIUM),
        }
        sample = bytearray(fixture_evtx("LAB", "Security", 1, [(EPOCH * 10**7, 4624, {"TargetUserName": "fixture"})]))
        struct.pack_into("<I4H", sample, 32, 128, 1, 3, 4096, 1)
        events = bytes(sample)
        self.data.update({NORMAL_EVTX: events, RENAMED_EVTX: events, NORMAL_REGISTRY: registry_backup(),
                          REGISTRY_BACKUP: registry_backup()})
        journal = build([(1_700_000_000_000_000, {"SYSLOG_IDENTIFIER": b"sshd",
                          "MESSAGE": b"Accepted publickey for admin from 198.51.100.7 port 41000 ssh2"})], True, "zstd")
        self.data.update({NORMAL_JOURNAL: journal, COPY_JOURNAL: journal})
        self.reads = []

    def walk(self):
        for inode, (path, data) in enumerate(self.data.items(), 1):
            yield FileEntry(path, inode, "file", len(data), path != DELETED)

    def read(self, path, offset, length):
        self.reads.append((path, offset, length))
        return self.data[path][offset:offset + length]


def test_magic_and_exact_schemas_not_names():
    vol = Volume()
    errors = []
    completed = frozenset({"browsers", "evtx", "journal"})
    hits = list(scan_deep_formats(vol, vol.walk(), errors, covered=completed))
    assert not errors
    assert {(h.source_path, h.kind, h.data["browser"]) for h in hits if h.module == DEEP_MODULE} == {
        (COPIED, "browser_visit", "chromium"), (COPIED, "browser_download", "chromium"),
        (FIREFOX, "browser_visit", "firefox"), (SAFARI, "browser_visit", "safari"),
    }
    assert all(h.data["profile"] is None and h.data["user"] is None for h in hits if h.module == DEEP_MODULE)
    event, = (h for h in hits if h.module == "windows.evtx")
    assert event.source_path == RENAMED_EVTX and event.data["event_id"] == 4624
    assert event.data["discovery"] == "deep_signature" and not event.data["recovered"]
    journal, = (h for h in hits if h.module == "linux.journal")
    assert journal.source_path == COPY_JOURNAL and journal.kind == "auth_event"
    assert journal.data["event"] == "ssh_login"
    assert journal.data["discovery"] == "deep_signature" and journal.timestamp_ns == 1_700_000_000_000_000_000
    hives = [h for h in hits if h.module == REGISTRY_MODULE]
    assert {h.source_path for h in hives} == {NORMAL_REGISTRY, REGISTRY_BACKUP}
    assert all(h.kind == "registry_hive_copy" and h.data["root_key"] == "FixtureRoot"
               and "values" not in h.data for h in hives)
    assert [(offset, length) for path, offset, length in vol.reads if path == OFFICE] == [(0, 16)]
    assert DELETED not in {path for path, *_ in vol.reads}
    for path in (NORMAL, NORMAL_EVTX, NORMAL_JOURNAL):
        assert [(offset, length) for name, offset, length in vol.reads if name == path] == [(0, 16)]
    test = candidate("deep_formats")
    assert {entry.path for entry in vol.walk() if test(entry)} == vol.data.keys() - {DELETED}
    assert [path for path, _, count in vol.reads if count == 16].count(OFFICE) == 1


def test_deep_search_cli_requires_paired_standard_scan_and_preserves_existing_artifacts(tmp_path, monkeypatch, capsys):
    vol = Volume()
    img = tmp_path / "synthetic.raw"
    img.write_bytes(b"fixture")
    folder = tmp_path / "case.noindex"
    slot = SimpleNamespace(part=Partition(0, 0, 16384, "none", ""))
    monkeypatch.setattr(commands_fs, "opened",
                        lambda _: nullcontext((object(), InProcessFs(vol), slot.part)))
    args = ["scan", str(img), "--case", str(folder), "--json", "--progress"]
    deep = ["--deep-search"]
    standard = [f"--no-{name}" for _, name in commands_fs.SCAN_DETECTORS if name not in {"browsers", "evtx", "journal"}]

    assert main(args + deep) != 0
    assert not folder.exists()
    assert main(args + standard) == 0
    assert json.loads(capsys.readouterr().out)["artifacts"] == {"browsers": 2, "evtx": 1, "journal": 1}
    assert {path for path, *_ in vol.reads} == {NORMAL, NORMAL_EVTX, NORMAL_JOURNAL}
    vol.reads.clear()
    slot.part = Partition(2, 0, 16384, "gpt", "")
    assert main(args + deep) != 0
    assert not vol.reads
    slot.part = Partition(0, 0, 16384, "none", "")
    assert main(args + deep) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["artifacts"] == {"deep_formats": 8}
    assert summary["deep_standard_covered"] == ["browsers", "evtx", "journal"]
    with closing(CaseDB(str(folder / "case.db"), readonly=True)) as db:
        rows = list(db.artifacts())
        assert {r["source_path"] for r in db.iter_evtx()} == {NORMAL_EVTX, RENAMED_EVTX}
    assert sum(row["module"] == "browser" for row in rows) == 2
    assert sum(row["module"] == DEEP_MODULE for row in rows) == 4
    history, verified = read(folder)
    assert verified and [run.mode for run in history] == ["deep", "full"]
    assert history[0].detectors == ("deep_formats",)
    assert finding_stage({"module": "windows.evtx"}) == "evtx"
    assert finding_stage({"module": "windows.evtx", "_deep_signature": True}) == "deep_formats"
    assert {row["source_path"] for row in rows if row["module"] == "linux.journal"} == {NORMAL_JOURNAL, COPY_JOURNAL}
    assert [r.mode for r in read(folder, latest_only=True)[0]] == ["full"]
    img.write_bytes(b"changed media")
    vol.reads.clear()
    assert main(args + deep) != 0
    assert not vol.reads


def test_deep_search_rejects_mixing_with_standard_flags(tmp_path):
    folder = tmp_path / "not-created.noindex"
    args = ["scan", str(tmp_path / "image"), "--case", str(folder)]
    assert main([*args, "--deep-search", "--preliminary", "--hashdb", "installed"]) != 0
    assert not Path(folder).exists()


def test_deep_rejects_signatures_without_valid_file_structure():
    vol = Volume()
    vol.data = {"/damaged-log": b"ElfFile\x00" + bytes(8192),
                "/damaged-hive": b"regf" + bytes(8192)}
    warnings = []
    assert list(scan_deep_formats(vol, vol.walk(), warnings)) == []
    assert any("unsupported EVTX file layout" in w for w in warnings)
    assert any("invalid first registry bin" in w for w in warnings)


def test_deep_journal_rejects_bad_layout():
    vol = Volume()
    broken = bytearray(vol.data[COPY_JOURNAL])
    broken[16] = 9
    vol.data = {COPY_JOURNAL: bytes(broken)}
    warnings = []
    assert list(scan_deep_formats(vol, vol.walk(), warnings)) == []
    assert warnings == [f"{COPY_JOURNAL}: invalid systemd journal header layout"]


@pytest.mark.parametrize("partial", [False, True])
def test_deep_fills_named_sources_after_triage_or_partial_standard(tmp_path, monkeypatch, capsys, partial):
    vol = Volume()
    img = tmp_path / "synthetic.raw"
    img.write_bytes(b"fixture")
    folder = tmp_path / "case.noindex"
    slot = Partition(0, 0, 16384, "none", "")
    monkeypatch.setattr(commands_fs, "opened", lambda _: nullcontext((object(), InProcessFs(vol), slot)))
    options = ["scan", str(img), "--case", str(folder), "--json", "--progress"]
    standard = {"browsers", "evtx", "journal"} if partial else {"signatures", "ransomware"}
    if partial:
        # Force a standard browser warning without invalidating the other
        # input types. Restore the fixture before performing DEEP SEARCH.
        data = vol.data[NORMAL]
        vol.data[NORMAL] = b"unreadable schema"
    assert main(options + [f"--no-{name}" for _, name in commands_fs.SCAN_DETECTORS if name not in standard]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == ("partial" if partial else "complete")
    if partial:
        vol.data[NORMAL] = data
    assert main(options + ["--deep-search"]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["deep_standard_covered"] == []
    with closing(CaseDB(str(folder / "case.db"), readonly=True)) as db:
        records = db.artifacts()
        assert {r["source_path"] for r in db.iter_evtx()} == {NORMAL_EVTX, RENAMED_EVTX}
    assert {r["source_path"] for r in records if r["module"] == DEEP_MODULE} == {NORMAL, COPIED, FIREFOX, SAFARI}
    assert {r["source_path"] for r in records if r["module"] == "linux.journal"} == {NORMAL_JOURNAL, COPY_JOURNAL}


def test_deep_excludes_only_verified_done_stage_and_exact_source():
    names = ("browsers", "evtx", "journal", "winactivity")
    timing = (42, (("browsers", "done", 2), ("evtx", "reused", None),
                    ("journal", "not_run", None), ("winactivity", "skipped", None)))
    path = "/evidence/image"
    source_id = "1" * 64
    scope = (path, 3, 0, "snapshot", None)
    clean = ScanRun(1, path, "full", "complete", names, 3, 0, "snapshot", None, 1, 0, timing, source_id)
    assert deep_covered((clean,), scope, source_id) == ("browsers", "evtx")
    for run in (replace(clean, status="partial"), replace(clean, warnings=1), replace(clean, timing=None),
                replace(clean, source_id=None), replace(clean, source_id="2" * 64), replace(clean, volume=1),
                replace(clean, partition=4), replace(clean, snapshot=None), replace(clean, mode="deep")):
        assert deep_covered((run,), scope, source_id) == ()


def test_deep_coverage_worker_parameter_is_strict():
    from analizator.worker.tasks.fs import TaskParamsError, validate

    params = {"op": "scan", "size": 1, "detectors": ["deep_formats"], "deep_covered": ["browsers", "evtx"]}
    assert validate(params)["deep_covered"] == ["browsers", "evtx"]
    for names in (["evtx", "evtx"], ["evtx", "browsers"], ["hashes"], "evtx"):
        with pytest.raises(TaskParamsError, match="deep coverage"):
            validate({**params, "deep_covered": names})
    with pytest.raises(TaskParamsError, match="deep coverage"):
        validate({**params, "detectors": ["signatures"]})
