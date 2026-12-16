"""Reopen the actual case after an interruption, including unfinished work."""
import json
import os
import sqlite3
import unittest
from argparse import Namespace
from contextlib import nullcontext, redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from analizator import commands_fs, commands_memory
from analizator.commands import Case
from analizator.contracts.types import Artifact, Partition
from analizator.fsbackend import InProcessFs
from analizator.memory import scan
from analizator.memory.layer import PhysicalLayer, Run
from analizator.scan_resume import checkpoint, fingerprint
from analizator.worker.bootstrap import TMP_ENV
from analizator.worker.tasks import fs_scan, memory


class ResumeTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.image = self.root / "sample.raw"
        self.image.write_bytes(bytes(16384))
        self.args = Namespace(case=str(self.root / "case.noindex"), examiner="test", allow_indexing=False,
                              json=True, progress=False, unsafe_no_sandbox=False, image=str(self.image),
                              dump=str(self.image), hashdb=None, text=["needle"], regex=[], ignore_case=False,
                              no_carve=False, no_banners=False, max_hits=10, yara=None)

    def results(self):
        db = sqlite3.connect(Path(self.args.case) / "case.db")
        try:
            return db.execute("SELECT kind, data FROM artifacts ORDER BY id").fetchall()
        finally:
            db.close()

    def test_disk(self):
        calls = []

        def detector(name):
            def run(fs, entries, errors):
                calls.append(name)
                yield Artifact(name, name, "/a")
                if calls == ["one", "two"]:
                    raise KeyboardInterrupt
            return run

        fs = InProcessFs(SimpleNamespace(fs_type="mock", walk=lambda: iter(())))
        part = Partition(0, 0, 16384, "none", "")
        modules = {n: (n, ("run",)) for n in ("one", "two")}
        fake = {n: SimpleNamespace(run=detector(n)) for n in modules}
        with (patch.object(commands_fs, "opened", return_value=nullcontext((None, fs, part))),
              patch.object(commands_fs, "SCAN_DETECTORS", [(n, n) for n in modules]),
              patch.object(fs_scan, "SIMPLE", modules), patch.dict("sys.modules", fake)):
            with self.assertRaises(KeyboardInterrupt):
                commands_fs.cmd_scan(self.args)
            self.assertEqual([k for k, _ in self.results()], ["one"])
            with redirect_stdout(StringIO()) as out:
                commands_fs.cmd_scan(self.args)
            self.assertEqual(json.loads(out.getvalue())["artifacts"], {"one": 1, "two": 1})
            self.assertEqual(calls, ["one", "two", "two"])
            self.assertEqual([k for k, _ in self.results()], ["one", "two"])

    def test_memory(self):
        block = b"needle https://example.org/ Linux version 6.1.0 sample banner\0".ljust(4096, b"\0")
        data = block * 6
        self.image.write_bytes(data)
        offsets = []

        def worker(*args, params, on_artifact, files, **kwargs):
            def emit(art):
                on_artifact(art)
                if art.kind == "memory_hit" and art.data["phys"] == 4096 and len(offsets) == 1:
                    raise KeyboardInterrupt

            with TemporaryDirectory() as tmp, patch.dict(os.environ, {TMP_ENV: tmp}):
                for name, value in files.items():
                    (Path(tmp) / name).write_bytes(value)
                offsets.append(json.loads(files.get("resume.jsonl", b"{}").splitlines()[0].decode()).get("done", 0))
                channel = SimpleNamespace(artifact=emit, read=lambda o, n: data[o:o+n], error=self.fail)
                memory.run(channel, memory.validate(params))
            return SimpleNamespace(status="ok", errors=[])

        with (patch("analizator.worker.supervisor.run_worker", worker), patch.object(scan, "CHUNK", 8192),
              patch.object(memory, "PROGRESS_EVERY", 4096)):
            with self.assertRaises(KeyboardInterrupt):
                commands_memory.cmd_memory_scan(self.args)
            with redirect_stdout(StringIO()) as out:
                commands_memory.cmd_memory_scan(self.args)
            resumed = self.results()
            self.assertEqual(json.loads(out.getvalue())["counts"]["memory_hit"], 6)
            self.assertEqual([json.loads(v)["count"] for k, v in resumed if k == "memory_url"], [6])
            self.args.case = str(self.root / "fresh.noindex")
            with redirect_stdout(StringIO()):
                commands_memory.cmd_memory_scan(self.args)
            self.assertEqual(offsets, [0, 4096, 0])
            self.assertEqual(resumed, self.results())

    def test_atomic_rollback_and_lock(self):
        case = Case(self.args.case, "test", False)
        try:
            with checkpoint(case, "disk", ["A"]) as job:
                with self.assertRaises(TimeoutError), checkpoint(case, "disk", ["A"]):
                    self.fail("simultaneous scan accepted")
                job.stage(Artifact("one", "first", "/a"))
                job.publish({"done": ["one"]})
                job.stage(Artifact("two", "second", "/b"))
                with self.assertRaises(TypeError):
                    job.publish({"done": object()})  # serialization fails after the artifact insert
        finally:
            case.close()
        self.assertEqual([k for k, _ in self.results()], ["first"])
        case = Case(self.args.case, "test", False)
        try:
            with checkpoint(case, "disk", ["A"]) as job:
                self.assertEqual(job.state, {"done": ["one"]})
        finally:
            case.close()

    def test_sparse_skip(self):
        calls = []
        layer = PhysicalLayer(lambda o, n: calls.append(o) or bytes(n), [Run(0, 0, 10), Run(40, 10, 20)], 30)
        list(layer.chunks(8, 2, 16))
        self.assertEqual(calls, [16, 22])
        with self.assertRaises(ValueError):
            list(layer.chunks(8, 2, 17))

    def test_identity_and_cleanup(self):
        def visit(option, expected, save=False):
            case = Case(self.args.case, "test", False)
            try:
                with checkpoint(case, "disk", [fingerprint(str(self.image)), option]) as job:
                    self.assertEqual(job.state, expected)
                    job.publish({"done": ["one"]} if save else None)
            finally:
                case.close()

        visit(1, {}, True)
        visit(2, {})
        visit(1, {"done": ["one"]})
        visit(1, {})
        visit(1, {}, True)
        self.image.write_bytes(b"new")
        visit(1, {})
