"""Regression cases for history, full dump findings and ATT&CK tooltips."""
import argparse
import json
import sqlite3
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from analizator.commands import Case
from analizator.commands_memory import _register, cmd_memory_export
from analizator.contracts.types import Artifact, FileEntry
from analizator.detect.attack import TECHNIQUES
from analizator.gui import jobs
from analizator.gui.attack_help import NOTES, tooltip
from analizator.memory.export import export_findings, export_match
from analizator.plugins.standard.browsers import history, scan_browsers
from analizator.rules.build import _techniques


class Files:
    def __init__(self, data):
        self.data = data

    def stat(self, path):
        if path not in self.data:
            raise FileNotFoundError(path)
        return FileEntry(path, 1, "file", len(self.data[path]))

    def read(self, path, offset, size):
        return self.data[path][offset:offset + size]


class AdditionTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_windows_and_wal(self):
        path = "/Users/Test/AppData/Local/Microsoft/Edge/User Data/Profile 2/History"
        db = self.root / "History"
        con = sqlite3.connect(db)
        try:
            con.executescript("""PRAGMA journal_mode=WAL;
                CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT);
                CREATE TABLE visits (url INTEGER, visit_time INTEGER);
                INSERT INTO urls VALUES (1,'https://example.test/');""")
            con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            con.execute("INSERT INTO visits VALUES (1,13344473600000000)")
            con.commit()
            data = db.read_bytes()
            wal = (self.root / "History-wal").read_bytes()
            fs = Files({path: data, path + "-wal": wal})
            errors = []
            visit, = scan_browsers(fs, [fs.stat(path)], errors)
            self.assertEqual(errors, [])
            self.assertEqual(visit.data["url"], "https://example.test/")
            self.assertEqual(visit.data["browser"], "edge")
            self.assertEqual(visit.data["profile"], "Profile 2")
            self.assertEqual(visit.timestamp_ns, 1700000000000000000)
            self.assertEqual(data, db.read_bytes())
            self.assertEqual(wal, (self.root / "History-wal").read_bytes())
            fs = Files({"/copy/History": data})
            self.assertEqual(list(history(fs, fs.stat("/copy/History"), [])), [])
        finally:
            con.close()

    def test_firefox(self):
        path = "/Users/Test/AppData/Roaming/Mozilla/Firefox/Profiles/xyz/places.sqlite"
        con = sqlite3.connect(":memory:")
        con.executescript("""CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT);
            CREATE TABLE moz_historyvisits (place_id INTEGER, visit_date INTEGER);
            INSERT INTO moz_places VALUES (1,'https://example.test/');
            INSERT INTO moz_historyvisits VALUES (1,1700000000000000);""")
        db = con.serialize()
        con.close()
        fs = Files({path: db, "/copied/places.sqlite": db})
        visit, = scan_browsers(fs, [fs.stat(path)], [])
        self.assertEqual(visit.data["user"], "Test")
        copy, = history(fs, fs.stat("/copied/places.sqlite"), [])
        self.assertEqual(copy.timestamp_ns, visit.timestamp_ns)

    def test_webcache(self):
        path = "/Users/Test/AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat"
        fs = Files({path: b"mock"})
        tables = [SimpleNamespace(name=name, columns=[SimpleNamespace(name=c) for c in cols])
                  for name, cols in [("Containers", ["ContainerId", "Name"]),
                                     ("Container_2", ["Url", "AccessedTime"]),
                                     ("Container_3", ["Url", "AccessedTime"])]]
        records = {"Containers": [[2, "History"], [3, "Content"]],
                   "Container_2": [["Visited: test@https://example.test/", 133444736000000000]]}
        with (patch("analizator.preview.ese_pages.read_header", return_value=SimpleNamespace(state=3)),
              patch("analizator.preview.ese_pages.Pages"),
              patch("analizator.preview.ese_db.catalog", return_value=tables),
              patch("analizator.preview.ese_db.rows", side_effect=lambda _, t, limit: records[t.name])):
            visit, = scan_browsers(fs, [fs.stat(path)], [])
            self.assertEqual(visit.data["url"], "https://example.test/")
            self.assertEqual(visit.timestamp_ns, 1700000000000000000)

    def test_export(self):
        dump = str(self.root / "dump.raw")
        case = Case(str(self.root / "case.noindex"), "mm", False)
        data = bytes((1 << 20) - 2) + b"whole hit" + bytes(8)
        Path(dump).write_bytes(data)
        try:
            sha = _register(case, dump)
            record = {"context": "ż" * 800, "length": 9, "file_offset": (1 << 20) - 2}
            ident = case.db.add_artifact(Artifact("memory", "memory_hit", dump, 10, record, ("T1055",)))
            case.db.add_artifact(Artifact("memory", "memory_url", "/other"))
            case.db.add_artifact(Artifact("volatility", "vol_row", dump))
            case.db.add_artifact(Artifact("other", "other", dump))
            out = str(self.root / "hits.json")
            self.assertEqual(export_findings(case, dump, out), 2)
            result = json.loads(Path(out).read_bytes())
            self.assertEqual(result["sha256"], sha)
            self.assertEqual(result["artifacts"][0]["data"], record)
            self.assertEqual(result["artifacts"][0]["attack"], ["T1055"])
            with self.assertRaises(FileExistsError):
                export_findings(case, dump, out)
            binary = str(self.root / "exact.bin")
            export_match(case, ident, dump, binary)
            self.assertEqual(Path(binary).read_bytes(), b"whole hit")
            Path(dump).write_bytes(b"x" + data[1:])
            with self.assertRaises(ValueError):
                export_match(case, ident, dump, binary + ".bad")
            self.assertFalse(Path(binary + ".bad").exists())
            self.assertEqual(jobs.findings_job("case", dump, out, "mm").args[-1], dump)
        finally:
            case.close()
        args = argparse.Namespace(case=str(case.dir), examiner="mm", allow_indexing=False, match=None,
                                  out=out + ".copy", dump=dump)
        self.assertEqual(cmd_memory_export(args), 0)

    def test_tips(self):
        self.assertFalse(set(TECHNIQUES) - set(NOTES))
        entries = _techniques([dict(type="attack-pattern", name="Example", description="Text <img>",
                                    external_references=[dict(source_name="mitre-attack", external_id="T9900")])])
        with patch("analizator.gui.attack_help.attack_catalogue", return_value=entries):
            s = tooltip("T9900, T1059.001, T9900")
            self.assertIn("Text &lt;img&gt;", s)
            self.assertIn("PowerShell", s)
            self.assertNotIn("<img>", s)
            self.assertEqual(s.count("Example"), 1)
