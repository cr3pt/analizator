"""Ordered parallel memory results, cancellation and resumption with an in-memory worker channel."""
import json
import sqlite3
import unittest
from argparse import Namespace
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
from types import SimpleNamespace
from unittest.mock import patch

from analizator import commands_memory
from analizator.memory import scan
from analizator.memory.parallel import Plan, resources
from analizator.worker.tasks import memory


class ParallelTests(unittest.TestCase):
    def test_resources(self):
        plan = resources(10 << 30, (8 << 30) + 7, 8)
        self.assertEqual(plan.threads, 7)
        shares = [plan.share(i) for i in range(7)]
        self.assertEqual(sum(shares), ((8 << 30) + 7) * 4 // 5)
        self.assertLessEqual(max(shares) - min(shares), 1)
        self.assertEqual(resources(4096, 8 << 30, 8).threads, 1)
        self.assertEqual(resources(10 << 30, 8 << 30, 1).threads, 1)

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "sample.mem"
        record = b"needle https://example.org/ Linux version 6.1.0 sample banner\0"
        self.data = bytearray((bytes(64) + record).ljust(4096, b"\0") * 12)
        self.data[4093:4099] = b"needle"
        self.path.write_bytes(self.data)
        self.args = Namespace(examiner="test", allow_indexing=False, json=True, progress=False,
                              unsafe_no_sandbox=False, dump=str(self.path), text=["needle"], regex=[],
                              ignore_case=False, no_carve=False, no_banners=False, max_hits=100, yara=None)
        self.starts = []

    def worker(self, *args, params, on_artifact, files, **kwargs):
        def emit(art):
            if self.interrupt and art.kind == "chunk_end" and art.data["start"] == 8192:
                raise RuntimeError("interrupted")
            on_artifact(art)

        if "stripe" in params:
            self.starts.append(params["stripe"][2])
            self.barrier.wait(timeout=5)
        self.assertFalse(files)
        errors = []
        channel = SimpleNamespace(artifact=emit, read=lambda o, n: bytes(self.data[o:o+n]), error=errors.append)
        memory.run(channel, memory.validate(params))
        return SimpleNamespace(status="ok", errors=errors)

    def run_scan(self, name, n, interrupt=False):
        self.interrupt = interrupt
        self.barrier = Barrier(n)
        self.args.case = str(self.root / (name + ".noindex"))
        with (patch("analizator.worker.supervisor.run_worker", self.worker),
              patch.object(commands_memory, "plan_scan", return_value=Plan(n, n << 30)),
              patch.object(scan, "CHUNK", 8192), patch.object(memory, "PROGRESS_EVERY", 4096),
              redirect_stdout(StringIO()) as out):
            commands_memory.cmd_memory_scan(self.args)
        db = sqlite3.connect(Path(self.args.case) / "case.db")
        try:
            return json.loads(out.getvalue()), db.execute("SELECT * FROM artifacts ORDER BY id").fetchall()
        finally:
            db.close()

    def test_resume_with_new_lane_count(self):
        with self.assertRaisesRegex(RuntimeError, "interrupted"):
            self.run_scan("resume", 3, True)
        resumed = self.run_scan("resume", 2)
        self.assertEqual(self.starts, [0, 0, 0, 8192, 8192])
        self.assertEqual(resumed, self.run_scan("serial", 1))
        self.assertEqual(resumed[0]["counts"], {"memory_hit": 13, "kernel_banner": 1, "memory_url": 1})

    def test_global_limit(self):
        self.args.max_hits = 3
        self.assertEqual(self.run_scan("parallel", 3), self.run_scan("serial", 1))

    def test_bad_stripe(self):
        with self.assertRaises(ValueError):
            memory.validate({"op": "scan", "size": 1, "stripe": [2, 2, 0]})
