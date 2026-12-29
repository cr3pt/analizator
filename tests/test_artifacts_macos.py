# FILE: tests/test_artifacts_macos.py
import plistlib
import sqlite3

import pytest

from analizator.artifacts.sqlite_mem import ArtifactDbError, open_bytes
from analizator.contracts.types import FileEntry
from analizator.plugins.standard import macos_quarantine as mq
from analizator.plugins.standard import macos_tcc as tcc
from analizator.timeutil import COCOA_OFFSET_S, NS

QDB = "/Users/anna/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2"
TCC_SYS = "/Library/Application Support/com.apple.TCC/TCC.db"
TCC_USER = "/Users/anna/Library/Application Support/com.apple.TCC/TCC.db"


def db_bytes(tmp_path, name, sql):
    path = tmp_path / name
    con = sqlite3.connect(path)
    con.executescript(sql)
    con.commit()
    con.close()
    return path.read_bytes()


def quarantine_db(tmp_path):
    return db_bytes(tmp_path, "q.db", """
        CREATE TABLE LSQuarantineEvent (LSQuarantineEventIdentifier TEXT, LSQuarantineTimeStamp REAL,
          LSQuarantineAgentBundleIdentifier TEXT, LSQuarantineAgentName TEXT,
          LSQuarantineDataURLString TEXT, LSQuarantineOriginURLString TEXT, LSQuarantineTypeNumber INT);
        INSERT INTO LSQuarantineEvent VALUES ('E1', 700000000.5, 'com.apple.Safari', 'Safari',
          'https://evil.example/x.dmg', 'https://evil.example/', 0);
        INSERT INTO LSQuarantineEvent VALUES ('E2', NULL, NULL, X'ff41', NULL, NULL, NULL);
    """)


def tcc_db(tmp_path, modern=True, tag=""):
    col = "auth_value INTEGER" if modern else "allowed INTEGER"
    return db_bytes(tmp_path, f"tcc{modern}{tag}.db", f"""
        CREATE TABLE access (service TEXT, client TEXT, client_type INT, {col},
          auth_reason INT, last_modified INT);
        INSERT INTO access VALUES ('kTCCServiceSystemPolicyAllFiles', 'com.evil.agent', 0,
          {2 if modern else 1}, 4, 1700000000);
        INSERT INTO access VALUES ('kTCCServiceSystemPolicyAllFiles', 'com.apple.Terminal', 0,
          {2 if modern else 1}, 4, 1700000001);
        INSERT INTO access VALUES ('kTCCServiceCamera', 'com.evil.agent', 0, 0, 4, 0);
    """)


class FakeFs:
    def __init__(self, files, fs_type="apfs", xattrs=None):
        self.files, self.fs_type, self._x = files, fs_type, xattrs or {}

    def entries(self):
        return [FileEntry(p, i, "file", len(d), True, 1, None, None, 7 * NS)
                for i, (p, d) in enumerate(self.files.items())]

    def read(self, path, offset, size):
        return self.files[path][offset:offset + size]

    def xattrs(self, path):
        return self._x.get(path, {})


def test_quarantine_events_db(tmp_path):
    fs = FakeFs({QDB: quarantine_db(tmp_path), "/other.db": b"x"})
    errors: list[str] = []
    arts = list(mq.scan_events_db(fs, fs.entries(), errors))
    assert errors == [] and [a.kind for a in arts] == ["quarantine_event"] * 2
    a, b = arts
    assert a.timestamp_ns == int((700000000.5 + COCOA_OFFSET_S) * NS)
    assert a.data["agent"] == "Safari" and a.data["data_url"] == "https://evil.example/x.dmg"
    assert b.timestamp_ns is None and b.data["agent"] == "\\xffA"


def test_quarantine_and_where_froms_xattrs():
    wf = plistlib.dumps(["https://evil.example/x.dmg", 5, "https://evil.example/"], fmt=plistlib.FMT_BINARY)
    fs = FakeFs({"/Users/anna/Downloads/x.dmg": b"x", "/clean": b"y", "/bad": b"z"}, xattrs={
        "/Users/anna/Downloads/x.dmg": {mq.QUARANTINE: b"0083;6553f100;Safari;ABCD-1", mq.WHERE_FROMS: wf},
        "/bad": {mq.QUARANTINE: b"zz;nothex", mq.WHERE_FROMS: b"garbage"},
    })
    arts = list(mq.scan_xattrs(fs, fs.entries(), []))
    assert len(arts) == 1
    d = arts[0].data
    assert arts[0].timestamp_ns == 0x6553F100 * NS and d["flags"] == 0x83 and d["agent"] == "Safari"
    assert d["where_froms"] == ["https://evil.example/x.dmg", "https://evil.example/"]
    assert list(mq.scan_xattrs(FakeFs(fs.files, "ext4", fs._x), fs.entries(), [])) == []


def test_linux_xdg_origin_xattrs():
    x = {"/home/u/dl.sh": {"user.xdg.origin.url": b"https://evil.example/dl.sh\0",
                           "user.xdg.referrer.url": b"https://ref.example/\xff", "security.selinux": b"ctx"},
         "/home/u/plain": {"security.selinux": b"ctx"}}
    fs = FakeFs({"/home/u/dl.sh": b"x", "/home/u/plain": b"y"}, "ext4", x)
    (art,) = mq.scan_xattrs(fs, fs.entries(), [])
    assert (art.module, art.kind, art.timestamp_ns) == ("linux.origin", "xdg_origin_xattr", 1)
    assert art.data == {"origin_url": "https://evil.example/dl.sh", "referrer_url": "https://ref.example/\\xff",
                        "severity": "info"}
    assert list(mq.scan_xattrs(FakeFs(fs.files, "apfs", x), fs.entries(), [])) == []


@pytest.mark.parametrize("modern", [True, False])
def test_tcc_both_schemas_and_severity(tmp_path, modern):
    fs = FakeFs({TCC_SYS: tcc_db(tmp_path, modern, "s"), TCC_USER: tcc_db(tmp_path, modern, "u")})
    arts = list(tcc.scan_tcc(fs, fs.entries(), []))
    assert len(arts) == 6
    sys_rows = [a for a in arts if a.source_path == TCC_SYS]
    assert [(a.data["client"], a.data["decision"], a.data["severity"]) for a in sys_rows] == [
        ("com.evil.agent", "allowed", "medium"), ("com.apple.Terminal", "allowed", "info"),
        ("com.evil.agent", "denied", "info")]
    assert sys_rows[0].data["scope"] == "system" and sys_rows[0].timestamp_ns == 1700000000 * NS
    assert sys_rows[2].timestamp_ns is None
    assert {a.data["scope"] for a in arts if a.source_path == TCC_USER} == {"user"}


def test_corrupt_or_foreign_databases_become_errors(tmp_path):
    other = db_bytes(tmp_path, "o.db", "CREATE TABLE t (x);")
    fs = FakeFs({QDB: b"SQLite format 3\x00" + b"\xff" * 200, TCC_SYS: other, TCC_USER: b"not sqlite"})
    errors: list[str] = []
    assert list(mq.scan_events_db(fs, fs.entries(), errors)) == []
    assert list(tcc.scan_tcc(fs, fs.entries(), errors)) == []
    assert len(errors) == 3 and all(e.startswith("/") for e in errors)


def test_in_memory_db_is_read_only(tmp_path):
    con = open_bytes(db_bytes(tmp_path, "w.db", "CREATE TABLE t (x); INSERT INTO t VALUES (1);"))
    with pytest.raises(sqlite3.OperationalError):
        con.execute("INSERT INTO t VALUES (2)")
    with pytest.raises(ArtifactDbError):
        open_bytes(b"nope")


@pytest.mark.parametrize(("fs_type", "attrs", "kind"), [
    ("apfs", {mq.QUARANTINE: b"0081;6553f100;Safari;"}, "quarantine_xattr"),
    ("ext4", {"user.xdg.origin.url": b"https://example.test/download"}, "xdg_origin_xattr"),
])
def test_quarantine_one_pass_matches_both_legacy_passes(tmp_path, fs_type, attrs, kind):
    from unittest.mock import Mock

    from analizator.worker.tasks.fs_scan import scan_artifacts

    files = {"/download": b"metadata", **{f"/clean/{i}": b"data" for i in range(64)},
             QDB: quarantine_db(tmp_path)}
    fs = FakeFs(files, fs_type, {"/download": attrs})
    fs.walk = Mock(side_effect=lambda: iter(fs.entries()))
    fs.xattrs = Mock(wraps=fs.xattrs)
    baseline_errors = []
    baseline = [*mq.scan_events_db(fs, fs.walk(), baseline_errors),
                *mq.scan_xattrs(fs, fs.walk(), baseline_errors)]
    assert fs.walk.call_count == 2 and fs.xattrs.call_count == len(files)
    fs.walk.reset_mock()
    fs.xattrs.reset_mock()
    params = {"detectors": ["quarantine"], "index_bytes": 0, "scan_no_precount": True}
    errors = []
    ordinary = list(scan_artifacts(fs, params, errors))
    assert fs.walk.call_count == 1 and fs.xattrs.call_count == len(files)
    assert [a.kind for a in ordinary] == [kind, "quarantine_event", "quarantine_event"]
    assert sorted(ordinary, key=lambda a: a.kind) == sorted(baseline, key=lambda a: a.kind)
    assert errors == baseline_errors == []

    # The supervisor feeds batches via one iterator. Requesting the catalog
    # twice after consuming it would not fail; it would silently lose xattrs.
    fs.walk.reset_mock()
    fs.xattrs.reset_mock()
    catalog = iter(fs.entries())
    replay = Mock(return_value=catalog)
    assert list(scan_artifacts(fs, params, errors, catalog_entries=replay)) == ordinary
    assert replay.call_count == 1 and fs.walk.call_count == 0
    assert fs.xattrs.call_count == len(files) and errors == []
