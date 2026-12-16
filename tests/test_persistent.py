"""Case-local derived data on real temporary SQLite databases."""
import contextlib
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from analizator import commands_search
from analizator.case_index import Volume, saved_volumes
from analizator.commands import Case
from analizator.contracts.types import FileEntry, Partition
from analizator.fsbackend import InProcessFs, WorkerFs
from analizator.gui.jobs import Target
from analizator.gui.model import Session
from analizator.gui.relations import cached_correlate
from analizator.imageio.raw import RawImage
from analizator.isolated import media_digests
from analizator.worker.tasks import fs


class Files:
    fs_type = "demo"
    calls = 0

    def walk(self, path="/"):
        self.calls += 1
        yield FileEntry("/data", 1, "dir", 0)
        yield FileEntry("/data/report.md", 2**64 - 1, "file", 70000, mtime_ns=3000)
        yield FileEntry("/data/other", 3, "file", 100)
        yield FileEntry("/data/empty", 4, "dir", 0)

    def read(self, path, offset, size):
        if path.endswith(".md"):
            return ("żółty lemon ".encode() + b" " * 65536 + b"tailword")[offset:offset + size]
        return b"%PDF-1.6"[offset:offset + size]


class Persistent(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.image = self.directory / "disk.raw"
        self.image.write_bytes(bytes(4096))
        self.files = Files()
        self.session = Session.__new__(Session)
        self.session.img = RawImage(str(self.image))
        self.addCleanup(self.session.img.close)
        self.session.partition_index = 0
        self.session.fs = InProcessFs(self.files)
        self.session.tz = None
        ev = SimpleNamespace(sha256=hashlib.sha256(bytes(4096)).hexdigest(), path=str(self.image))
        self.case = SimpleNamespace(dir=self.directory, evidence=lambda: [ev])
        self.vol = Volume.current(self.case, self.session, Target(str(self.image)))
        self.session.catalog = self.vol

    def test_build_reuse_and_offline(self):
        self.vol.build(self.session, lambda: False)
        self.vol.build(self.session, lambda: False)
        self.session.children()
        self.assertEqual(self.session.folder_kinds["/data"], "Mixed")
        self.assertEqual(self.session.find(lambda r: True)[0][0]["path"], "/data/report.md")
        self.assertEqual(self.session.find_path("REPORT")[0][0]["path"], "/data/report.md")
        self.assertEqual(self.files.calls, 1)
        self.session.img.close()
        self.image.unlink()
        vol, = saved_volumes(self.directory)
        self.assertEqual(vol.page("lemon", 0)[0]["ext"], ".md")
        self.assertEqual(vol.page("report.md", 0)[0]["inode"], str(2**64 - 1))
        self.assertIn("pdf", vol.page("other", 0)[0]["magic"].lower())
        self.assertFalse(vol.page("tailword", 0))
        self.assertEqual(vol.page("", 3)[0]["kind"], "dir")

    def test_index_worker(self):
        def run(params, on_entry, on_artifact, meta_kind):
            ch = SimpleNamespace(entry=on_entry, artifact=lambda a: on_artifact(a) if a.kind == meta_kind else None)
            fs.run(ch, fs.validate(dict(params, size=4096)), lambda *_: self.files)
            return []

        backend = WorkerFs(self.session.img, Partition(0, 0, 4096, "none", ""))
        rows = []
        with patch.object(backend, "_run", run), patch("analizator.worker.tasks.fs_crypto.layer",
                                                       side_effect=lambda ch, image, *_: image):
            backend.index_files(lambda *args: rows.append(args))
        self.assertEqual(len(rows), 4)
        self.assertIn("lemon", rows[1][2])
        self.assertNotIn("tailword", rows[1][2])

    def test_saved_query_ids(self):
        directory = self.directory / "case.noindex"
        case = Case(str(directory), "test", False)
        case.db.add_evidence(self.session.img.info(), media_digests(self.session.img))
        case.close()
        args = SimpleNamespace(case=str(directory), text=["lemon"], regex=[], ignore_case=True,
                               max_hits=10000, max_size=1 << 30, path="/", image=str(self.image),
                               examiner="test", allow_indexing=False, json=True)
        opened = contextlib.nullcontext((self.session.img, self.session.fs, SimpleNamespace(index=0)))
        with patch.object(commands_search, "opened", return_value=opened), contextlib.redirect_stdout(io.StringIO()):
            commands_search.cmd_search(args)
        vol = Volume(directory, self.vol.info)
        self.assertEqual(vol.results.get(vol.key, "query", "lemon"), [[1], 0])
        self.assertIsNone(vol.results.get(vol.key, "query", "other"))

    def test_interrupted_rebuild(self):
        self.vol.build(self.session, lambda: False)
        checks = iter((False, False, True))
        with self.assertRaises(InterruptedError):
            self.vol.build(self.session, lambda: next(checks), force=True)
        self.assertEqual(len(self.vol.page("", 0)), 4)

    def test_scopes_and_change(self):
        self.vol.results.put(self.vol.key, "report", "/one", ["abc", True, ""])
        for args in (dict(volume=1), dict(snapshot="yesterday"), dict(shadow=0)):
            new = Volume.current(self.case, self.session, Target(str(self.image), **args))
            self.assertIsNone(new.results.get(new.key, "report", "/one"))
        self.session.img.close()
        self.image.write_bytes(bytes(8192))
        with self.assertRaises(ValueError):
            self.vol.check(self.session.img)
        with RawImage(str(self.image)) as img:
            self.session.img = img
            new = Volume.current(self.case, self.session, Target(str(self.image)))
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                new.build(self.session, lambda: False)
            self.assertFalse(new.ready())

    def test_live_annotations(self):
        rows = [dict(id=i, path=str(i), module="demo", kind="file", ts_ns=i, time=str(i),
                     detail=json.dumps({"sha256": "a" * 64})) for i in range(2)]
        self.assertEqual(len(cached_correlate(rows, self.directory)), 1)
        rows[0]["tags"] = "checked"
        with patch("analizator.gui.relations.correlate", side_effect=AssertionError):
            self.assertEqual(cached_correlate(rows, self.directory)[0]["matches"][0][0]["tags"], "checked")
        rows[0]["detail"] = "{}"
        self.assertFalse(cached_correlate(rows, self.directory))
