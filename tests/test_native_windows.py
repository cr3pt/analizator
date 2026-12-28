import gzip
import json
import struct
import tempfile
from pathlib import Path
from unittest import TestCase

from analizator.artifacts.regf import Hive
from analizator.artifacts.windows_records import browse
from analizator.casedb import CaseDB
from analizator.contracts.types import Artifact, FileEntry
from analizator.detect.evtx_rules import Pack, load
from analizator.plugins.standard.windows_activity import Source, scan_activity, shimcache, srum
from analizator.preview.plugin import Options
from analizator.preview.registry import render
from tests.ntfs_build import file_record, filetime

DATA = Path(__file__).parent / "data"
TS = 1_700_000_000_000_000_000


class Fs:
    def __init__(self, files):
        self.files = files

    def stat(self, path):
        return FileEntry(path, 1, "file", len(self.files[path]))

    def read(self, path, start, length):
        return self.files[path][start:start + length]


def hive(path, values):
    raw = bytearray(8192)
    raw[:4] = b"regf"
    raw[4096:4100] = b"hbin"
    struct.pack_into("<I", raw, 40, 4096)
    pos = 32

    def cell(data):
        nonlocal pos
        start = pos
        size = (len(data) + 11) & ~7
        struct.pack_into("<i", raw, 4096 + pos, -size)
        raw[4100 + pos:4100 + pos + len(data)] = data
        pos += size
        return start

    refs = []
    for name, kind, value in values:
        refs.append(cell(struct.pack("<2sHIIIHH", b"vk", len(name), len(value), cell(value), kind, 1, 0)
                         + name.encode()))
    items = cell(b"".join(struct.pack("<I", ref) for ref in refs))
    child = None
    for name in reversed(path.split("/")):
        data = bytearray(76)
        struct.pack_into("<2sHQ", data, 0, b"nk", 32, filetime(TS))
        struct.pack_into("<H", data, 72, len(name))
        if child is None:
            struct.pack_into("<II", data, 36, len(refs), items)
        else:
            struct.pack_into("<I", data, 20, 1)
            struct.pack_into("<I", data, 28, cell(struct.pack("<2sHI", b"li", 1, child)))
        child = cell(data + name.encode())
    struct.pack_into("<I", raw, 36, child)
    return bytes(raw)


def event(eid=4624, **fields):
    return {"id": 9, "timestamp_ns": TS, "source_path": "Security.evtx",
            "data": {"event_id": eid, "channel": "Security", "computer": "PC", "fields": fields}}


class TestNative(TestCase):
    def test_tau(self):
        pack = Pack()
        pack.add({"title": "remote", "kind": "evtx", "filter": {
            "condition": "logon and not ignored",
            "logon": {"Event.System.EventID": 4624, "Event.EventData.LogonType": 10},
            "ignored": [{"Event.EventData.TargetUserName": "i*test*"}, {"Event.EventData.IpAddress": ["-", "::1"]}]
        }}, "remote.yml")
        rows = [event(LogonType="10", TargetUserName="aTEST"), event(LogonType=10, IpAddress="::1"),
                event(LogonType=10, TargetUserName="admin"), event(LogonType=3)]
        hits = list(pack.match(rows))
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].data["engine"], "chainsaw")

    def test_zircolite(self):
        pack = Pack()
        q = "SELECT * FROM logs WHERE EventID IN (1, 3) AND (Image LIKE '%cmd.exe' OR Parent = 'x')"
        pack.add({"title": "a", "rule": [q]}, "ok")
        pack.add({"title": "b", "rule": [q, q + "; DROP TABLE logs"]}, "bad")
        pack.add({"title": "c", "rule": ["SELECT * FROM logs WHERE NOT Missing = 'x'"]}, "missing")
        pack.add({"title": "d", "rule": ["SELECT * FROM logs WHERE Image LIKE 'a!_c' ESCAPE '!'"]}, "esc")
        self.assertIn("bad", pack.skipped)
        hits = list(pack.match([event(1, Image="CMD.EXE"), event(2, Image="cmd.exe"), event(4, Image="a_c")]))
        self.assertEqual([a.data["title"] for a in hits], ["a", "d"])

    def test_hayabusa(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "rules.yml").write_text("""title: test
level: high
detection:
  s:
    EventID: 4624
    ProviderName: Demo
  condition: s
---
title: unsupported
kind: evtx
filter:
  Unknown.Field: test
""", encoding="utf-8")
            pack = load(folder)
            self.assertEqual(len(pack.skipped), 1)
            row = event()
            row["data"]["provider"] = "Demo"
            self.assertEqual(next(pack.match([row])).data["artifact_id"], 9)

    def test_db(self):
        db = CaseDB(":memory:")
        self.addCleanup(db.close)
        pack = load("builtin")
        self.assertEqual(pack.counts["builtin"], 6)
        for i in range(3):
            db.add_artifact(Artifact("windows.evtx", "evtx_event", "x", TS + i, event(LogonType=10)["data"]))
        self.assertEqual(db.store_evtx_rules(pack.match(db.iter_evtx())), {"low": 3})
        self.assertFalse(db.store_evtx_rules(pack.match(db.iter_evtx())))
        self.assertEqual(len(db.artifacts("evtx_rule_match")), 3)

    def test_activity(self):
        path = "C:\\test.exe".encode("utf-16-le")
        payload = struct.pack("<H", len(path)) + path + struct.pack("<QI", filetime(TS), 0)
        cache = struct.pack("<I", 52) + bytes(48) + b"10ts" + struct.pack("<II", 0, len(payload)) + payload
        system = hive("ROOT/ControlSet001/Control/Session Manager/AppCompatCache", [("AppCompatCache", 3, cache)])
        am = hive("ROOT/Root/InventoryApplicationFile/test", [("LowerCaseLongPath", 1, path),
                  ("FileId", 1, ("0000" + "a" * 40).encode("utf-16-le"))])
        fs = Fs({"/SYSTEM": system, "/Amcache.hve": am})
        errors = []
        arts = list(scan_activity(fs, map(fs.stat, fs.files), errors))
        self.assertFalse(errors)
        self.assertEqual([a.kind for a in arts], ["amcache", "shimcache"])
        self.assertEqual(arts[1].data["amcache_sha1"], "a" * 40)
        self.assertEqual(arts[1].timestamp_ns, TS)
        self.assertRaises(ValueError, list, shimcache(cache[:-1]))
        preview = list(render(Source(fs, "/Amcache.hve", len(am)), Options()))
        self.assertIn("test.exe", json.dumps(preview))
        matches = list(browse(fs, "/Amcache.hve", r"test\.exe$", True, 5, errors))
        self.assertEqual(len(matches), 1)

    def test_bad_offset(self):
        damaged = bytearray(hive("ROOT", []))
        struct.pack_into("<I", damaged, 36, 0xffffffff)
        src = Source(Fs({"/bad": damaged}), "/bad", len(damaged))
        with self.assertRaises(ValueError):
            list(Hive(src).keys())

    def test_srum(self):
        raw = gzip.decompress((DATA / "ese" / "SRUDB.dat.gz").read_bytes())
        fs = Fs({"/SRUDB.dat": raw})
        stats = {}
        for a in srum(Source(fs, "/SRUDB.dat", len(raw))):
            if a.kind == "srum_network" and a.data["autoincid"] == 3495:
                self.assertEqual(a.timestamp_ns, 1509881520000000000)
                self.assertTrue(a.data["application"])
                self.assertTrue(str(a.data["user"]).startswith("S-1-"))
            stats[a.kind] = stats.get(a.kind, 0) + 1
        self.assertGreater(stats.pop("srum_network_total"), 0)
        self.assertEqual(stats, {"srum_network": 1840, "srum_resources": 16183, "srum_connectivity": 260})
        self.assertEqual(next(browse(fs, "/SRUDB.dat", "", False, 1, [])).kind, "ese")

    def test_mft_and_evtx(self):
        fs = Fs({"/$MFT": file_record(0, "Demo.exe", 5, (TS,) * 4),
                 "/security": gzip.decompress((DATA / "evtx" / "security.evtx.gz").read_bytes())})
        self.assertEqual(next(browse(fs, "/$MFT", "demo.exe", False, 1, [])).kind, "mft")
        errors = []
        hits = list(browse(fs, "/security", "Security", False, 2, errors))
        self.assertEqual(len(hits), 2)
        self.assertIn("record output truncated at --limit", errors)

    def test_tau_against_security_fixture(self):
        from analizator.plugins.standard.windows_evtx import scan_evtx

        path = "/Security.evtx"
        fs = Fs({path: gzip.decompress((DATA / "evtx" / "security.evtx.gz").read_bytes())})
        db = CaseDB(":memory:")
        self.addCleanup(db.close)
        errors = []
        for record in scan_evtx(fs, [fs.stat(path)], errors):
            db.add_artifact(record)
        self.assertFalse(errors)
        pack = Pack()
        pack.add({"title": "interactive", "kind": "evtx", "filter": {
            "Event.System.EventID": 4624, "Event.EventData.LogonType": 2}}, "interactive.yml")
        self.assertEqual(db.store_evtx_rules(pack.match(db.iter_evtx())), {"medium": 84})
        self.assertFalse(db.store_evtx_rules(pack.match(db.iter_evtx())))
        for row in db.artifacts("evtx_rule_match"):
            source = db.artifact(row["data"]["artifact_id"])
            assert source is not None
            self.assertEqual(source["data"]["fields"]["LogonType"], "2")
