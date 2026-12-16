"""Small image browser and single-artifact export regression tests."""
import json
import unittest
from argparse import Namespace
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from analizator.commands import Case, cmd_export_artifact
from analizator.contracts.types import Artifact, FileEntry
from analizator.gui import jobs
from analizator.worker.tasks.fs import folder_kind, magic_type


class InspectionTests(unittest.TestCase):
    def test_children(self):
        for kinds, expected in [([], "Empty"), (["dir"], "Folders"), (["file"], "Files"),
                                (["dir", "file"], "Mixed")]:
            fs = SimpleNamespace(walk=lambda path, kinds=kinds: iter(
                FileEntry(path + "/" + str(i), i, kind, 42) for i, kind in enumerate(kinds)))
            self.assertEqual(folder_kind(fs, "/dir"), expected)

    def test_signature(self):
        fs = SimpleNamespace(read=lambda *_: b"%PDF-1.6")
        self.assertIn("pdf", magic_type(fs, FileEntry("/x.txt", 1, "file", 8)))

    def test_search_job(self):
        job = jobs.search_job("case", jobs.Target("a.dd", 2, 1, snapshot="old"), "-foo")
        self.assertIn("--text=-foo", job.args)
        self.assertIn("--snapshot", job.args)
        self.assertIn("--volume", job.args)

    def test_export(self):
        with TemporaryDirectory() as root:
            directory = str(Path(root) / "case.noindex")
            case = Case(directory, "test", False)
            try:
                ident = case.db.add_artifact(Artifact("unit", "test", "/a", data={"value": "żółć"}))
            finally:
                case.close()
            out = Path(root) / "export.json"
            args = Namespace(case=directory, id=ident, examiner="test", out=str(out), allow_indexing=False)
            self.assertEqual(cmd_export_artifact(args), 0)
            self.assertEqual(json.loads(out.read_bytes())["data"]["value"], "żółć")
            with self.assertRaises(FileExistsError):
                cmd_export_artifact(args)
