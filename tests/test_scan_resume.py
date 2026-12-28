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
from analizator.contracts.types import Artifact, FileEntry, Partition
from analizator.fsbackend import InProcessFs
from analizator.gui import jobs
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

    def test_partial_disk_results(self):
        def scan_disk(dets, emit, *args, **kwargs):
            emit(Artifact("one", "one", "/a"))
            return warnings

        part = Partition(0, 0, 16384, "none", "")
        fs = SimpleNamespace(fs_type="mock", scan=scan_disk)
        pack = SimpleNamespace(counts={"zircolite": 1}, skipped=[], diagnostics={}, fingerprints=[],
                               incomplete={}, malformed=0, match=lambda rows: iter(()), skipped_categories=dict)
        self.args.evtx_rules = "builtin"
        for warnings, missing, strict, expected in [
            ([], {}, True, 0),
            (["read error", "read error"], {}, False, 0),
            (["read error"], {}, True, 4),
            ([], {"example": 3}, True, 4),
        ]:
            pack.incomplete = missing
            self.args.fail_on_partial = strict
            with (patch.object(commands_fs, "opened", return_value=nullcontext((None, fs, part))),
                  patch.object(commands_fs, "SCAN_DETECTORS", [("one", "one")]),
                  patch("analizator.detect.evtx_rules.load", return_value=pack),
                  redirect_stdout(StringIO()) as out):
                self.assertEqual(commands_fs.cmd_scan(self.args), expected)
            result = json.loads(out.getvalue())
            self.assertEqual(result["status"], "partial" if warnings or missing else "complete")
            self.assertEqual(result["errors"], int(bool(warnings or missing)))
            self.assertEqual(result.get("missing_source_values", {}), missing)
            audit = Path(self.args.case, "audit.jsonl").read_text(encoding="utf-8")
            last = json.loads(audit.splitlines()[-1])["event"]
            self.assertEqual(last["action"], "scan_done")
            self.assertEqual(last["details"]["status"], result["status"])
        self.assertEqual(len(self.results()), 4)

    def test_disk_finalization_reopens_without_duplicate_artifacts_or_audit(self):
        from analizator import audit as audit_module
        from analizator.audit import verify
        from analizator.scan_resume import Checkpoint

        class Interrupted(BaseException):
            pass

        original_publish = Checkpoint.publish
        original_done = commands_fs._audit_disk_done
        original_atomic = audit_module._atomic_text

        def stop_inside_audit(*args, **kwargs):
            def stop_at_sidecar(path, text):
                if path.endswith(".head"):
                    raise Interrupted
                original_atomic(path, text)

            with patch.object(audit_module, "_atomic_text", stop_at_sidecar):
                original_done(*args, **kwargs)

        for boundary, expected_rescan in [("before_commit", True), ("before_audit", False),
                                          ("inside_audit", False), ("after_audit", False)]:
            with self.subTest(boundary=boundary):
                self.args.case = str(self.root / f"{boundary}.noindex")
                scan_calls = 0

                def scan_disk(dets, emit, *args, **kwargs):
                    nonlocal scan_calls
                    scan_calls += 1
                    emit(Artifact("one", "one", "/a"))
                    return []

                def stop_before_commit(job, *args, **kwargs):
                    if kwargs.get("finalization") is not None:
                        raise Interrupted
                    return original_publish(job, *args, **kwargs)

                part = Partition(0, 0, 16384, "none", "")
                fs = SimpleNamespace(fs_type="mock", scan=scan_disk)
                hooks = {
                    "before_commit": patch.object(Checkpoint, "publish", stop_before_commit),
                    "before_audit": patch.object(commands_fs, "_audit_disk_done", side_effect=Interrupted),
                    "inside_audit": patch.object(commands_fs, "_audit_disk_done", stop_inside_audit),
                    "after_audit": patch.object(Checkpoint, "clear_finalization", side_effect=Interrupted),
                }
                with (patch.object(commands_fs, "opened", return_value=nullcontext((None, fs, part))),
                      patch.object(commands_fs, "SCAN_DETECTORS", [("one", "one")]),
                      redirect_stdout(StringIO()) as out):
                    with hooks[boundary], self.assertRaises(Interrupted):
                        commands_fs.cmd_scan(self.args)
                    self.assertEqual(commands_fs.cmd_scan(self.args), 0)

                self.assertEqual(scan_calls, 2 if expected_rescan else 1)
                self.assertEqual(len(self.results()), 1)
                self.assertEqual(json.loads(out.getvalue())["status"], "complete")
                audit = Path(self.args.case, "audit.jsonl")
                self.assertTrue(verify(str(audit)).ok)
                events = [json.loads(line)["event"] for line in audit.read_text(encoding="utf-8").splitlines()]
                done = [ev for ev in events if ev["action"] == "scan_done"]
                self.assertEqual(len(done), 1)
                self.assertEqual(done[0]["details"]["run_id"], events[-2]["details"]["run_id"])

    def test_interrupted_evtx_is_reported_as_partial_without_replaying_base_scan(self):
        class Interrupted(BaseException):
            pass

        def scan_disk(dets, emit, *args, **kwargs):
            emit(Artifact("one", "one", "/a"))
            return []

        part = Partition(0, 0, 16384, "none", "")
        fs = SimpleNamespace(fs_type="mock", scan=scan_disk)
        self.args.evtx_rules = "builtin"
        self.args.fail_on_partial = True
        with (patch.object(commands_fs, "opened", return_value=nullcontext((None, fs, part))),
              patch.object(commands_fs, "SCAN_DETECTORS", [("one", "one")]),
              patch("analizator.detect.evtx_rules.load", return_value=SimpleNamespace(counts={"sigma": 1})),
              patch("analizator.commands_windows.apply_rules", side_effect=Interrupted) as rules,
              redirect_stdout(StringIO()) as out):
            with self.assertRaises(Interrupted):
                commands_fs.cmd_scan(self.args)
            self.assertEqual(commands_fs.cmd_scan(self.args), 4)

        rules.assert_called_once()
        self.assertEqual(len(self.results()), 1)
        self.assertEqual(json.loads(out.getvalue())["status"], "partial")
        audit = Path(self.args.case, "audit.jsonl").read_text(encoding="utf-8")
        self.assertEqual(sum(json.loads(line)["event"]["action"] == "scan_done" for line in audit.splitlines()), 1)

    def test_evtx_rules_partial_exit(self):
        from analizator.cli import main

        case = Case(self.args.case, "test", False)
        case.audit.append("test", "scan_done", str(self.image))
        case.close()
        pack = SimpleNamespace(counts={"zircolite": 1}, skipped=[], diagnostics={}, fingerprints=[],
                               incomplete={"example": 2}, malformed=0, match=lambda rows: iter(()),
                               skipped_categories=dict)
        for flags, expected in [([], 0), (["--fail-on-partial"], 4)]:
            with patch("analizator.detect.evtx_rules.load", return_value=pack), redirect_stdout(StringIO()) as out:
                self.assertEqual(main(["evtx-rules", "--case", self.args.case, *flags]), expected)
            result = json.loads(out.getvalue())
            self.assertEqual(result["status"], "partial")
            self.assertEqual(result["missing_source_values"], {"example": 2})
            self.assertEqual(result["skipped_categories"], {})

    def test_rescan_does_not_create_sigma_burst(self):
        from analizator.casedb import CaseDB
        from tests.test_windows_rule_compatibility import Pack, link, row, sigma

        def scan_disk(dets, emit, *args, **kwargs):
            event = dict(row(1)["data"], record_id=1, record_offset=offset, source_inode=9)
            emit(Artifact("windows.evtx", "evtx_event", "/Security.evtx", 100, event))
            return []

        pack = Pack()
        sigma(pack, "login", {"EventID": 4625})
        link(pack, "event_count", ["login"], condition={"gte": 2})
        part = Partition(0, 0, 16384, "none", "")
        fs = SimpleNamespace(fs_type="mock", scan=scan_disk)
        for i, (offset, volume, expected) in enumerate([(4608, 0, 1), (4608, 0, 1), (4704, 0, 2), (4608, 1, 3)]):
            self.args.volume = volume
            self.args.rescan = i > 0
            with (patch.object(commands_fs, "opened", return_value=nullcontext((None, fs, part))),
                  patch.object(commands_fs, "SCAN_DETECTORS", [("windows.evtx", "evtx")]),
                  redirect_stdout(StringIO())):
                self.assertEqual(commands_fs.cmd_scan(self.args), 0)
            db = CaseDB(str(Path(self.args.case) / "case.db"))
            try:
                stored = db.artifacts("evtx_event")
                self.assertEqual(len(stored), expected)
                self.assertEqual(stored[-1]["data"]["record_offset"], offset)
                events = list(db.iter_evtx())
                self.assertEqual(len(events), expected)
                self.assertEqual(events[0]["id"], 1)
                self.assertEqual([a.data["count"] for a in pack.match(events)], list(range(2, expected + 1)))
            finally:
                db.close()

    def test_evtx_without_provenance_and_changed_records(self):
        from analizator.casedb import CaseDB

        db = CaseDB(":memory:")
        self.addCleanup(db.close)
        for data in [{}, {}, {"record_offset": 1}, {"record_offset": 1},
                     {"scan_source": "a", "source_inode": 9, "record_offset": 1, "recovered": True},
                     {"scan_source": "a", "source_inode": 9, "record_offset": 1, "recovered": False}]:
            db.add_artifact(Artifact("windows.evtx", "evtx_event", "/a.evtx", 100, data))
        self.assertEqual(len(list(db.iter_evtx())), 6)

    def test_public_evtx_offsets(self):
        import gzip

        from analizator.artifacts.evtx_file import RECORD_MAGIC
        from analizator.plugins.standard.windows_evtx import scan_evtx

        data = gzip.decompress((Path(__file__).parent / "data/evtx/security.evtx.gz").read_bytes())
        fs = SimpleNamespace(read=lambda path, off, n: data[off:off + n])
        events = list(scan_evtx(fs, [FileEntry("/Security.evtx", 9, "file", len(data))], []))
        offsets = {off for a in events if isinstance(off := a.data["record_offset"], int)}
        self.assertEqual(len(events), 2286)
        self.assertEqual(len(offsets), len(events))
        self.assertEqual(sum(bool(a.data["recovered"]) for a in events), 25)
        self.assertTrue(all(data.startswith(RECORD_MAGIC, off) for off in offsets))

    def test_job_flags(self):
        with patch.object(jobs, "detector_help", return_value={"one": "example"}):
            for flag in (True, False):
                disk = jobs.scan_job("c", jobs.Target("disk.dd", 2), [], rescan=flag)
                ram = jobs.memory_scan_job("c", "dump.mem", rescan=flag)
                for job in (disk, ram):
                    self.assertEqual("--rescan" in job.args, flag)
                    self.assertIn("--progress", job.args)

    def test_disk_signature_cursor(self):
        reads = []

        def read(path, offset, length):
            reads.append(path)
            if len(reads) == 3:
                raise KeyboardInterrupt
            return b"%PDF-1.6"

        items = [FileEntry(f"/{i}.jpg", i, "file", 8) for i in range(4)]
        fs = InProcessFs(SimpleNamespace(fs_type="mock", walk=lambda: iter(items), read=read))
        part = Partition(0, 0, 16384, "none", "")
        with (patch.object(commands_fs, "opened", return_value=nullcontext((None, fs, part))),
              patch.object(commands_fs, "SCAN_DETECTORS", [("detect.signature", "signatures")]),
              patch("analizator.worker.tasks.scan_index.SAVE_INTERVAL", 0)):
            with self.assertRaises(KeyboardInterrupt):
                commands_fs.cmd_scan(self.args)
            self.assertEqual(len(self.results()), 2)
            with redirect_stdout(StringIO()) as out:
                commands_fs.cmd_scan(self.args)
            self.assertEqual(json.loads(out.getvalue())["artifacts"], {"signatures": 4})
            self.assertEqual(reads, ["/0.jpg", "/1.jpg", "/2.jpg", "/2.jpg", "/3.jpg"])
            self.assertEqual(len(self.results()), 4)

    def test_yara_resume_keeps_exact_coverage(self):
        import pytest

        pytest.importorskip("yara_x")
        rules = self.root / "fixture.yar"
        rules.write_text('rule resume_test { strings: $text = "fixture" condition: $text }', encoding="utf-8")
        self.args.yara = str(rules)
        reads = []
        payload = b"fixture"
        items = [FileEntry(f"/{i}.txt", i, "file", len(payload)) for i in range(4)]

        def read(path, offset, length):
            reads.append(path)
            if len(reads) == 3:
                raise KeyboardInterrupt
            return payload[offset:offset + length]

        fs = InProcessFs(SimpleNamespace(fs_type="mock", walk=lambda: iter(items), read=read))
        part = Partition(0, 0, 16384, "none", "")
        with (patch.object(commands_fs, "opened", return_value=nullcontext((None, fs, part))),
              patch.object(commands_fs, "SCAN_DETECTORS", []),
              patch("analizator.worker.tasks.scan_index.SAVE_INTERVAL", 0)):
            with self.assertRaises(KeyboardInterrupt):
                commands_fs.cmd_scan(self.args)
            self.assertEqual(len(self.results()), 2)
            with redirect_stdout(StringIO()) as out:
                commands_fs.cmd_scan(self.args)
        summary = json.loads(out.getvalue())
        self.assertEqual(summary["artifacts"], {"yara": 4})
        self.assertEqual(summary["yara_coverage"]["files_scanned"], 4)
        self.assertEqual(summary["yara_coverage"]["rule_matches"], 4)
        self.assertEqual(reads, ["/0.txt", "/1.txt", "/2.txt", "/2.txt", "/3.txt"])
        self.assertEqual(len(self.results()), 4)

    def test_hash_scan_resume_skips_committed_reads(self):
        import hashlib
        from contextlib import closing

        from analizator.detect.hashlist import HashDB
        from analizator.known import Scope, read_known

        self.args.hashdb = str(self.root / "hashes.db")
        entries = [FileEntry(f"/{i}.txt", i, "file", 12) for i in range(5)]
        bodies = {e.path: e.path.encode().ljust(12, b" ") for e in entries}
        values = {e.path: hashlib.sha256(bodies[e.path]).hexdigest() for e in entries}
        with closing(HashDB(self.args.hashdb)) as db:
            db.import_lines("good", "good", [values["/0.txt"], values["/4.txt"]])
            db.import_lines("bad", "bad", [values["/1.txt"], values["/3.txt"]])
        reads = []

        def read(path, offset, length):
            reads.append(path)
            if len(reads) == 3:
                raise KeyboardInterrupt
            return bodies[path][offset:offset + length]

        fs = InProcessFs(SimpleNamespace(fs_type="mock", walk=lambda _path="/": iter(entries), read=read))
        part = Partition(0, 0, 16384, "none", "")
        with (patch.object(commands_fs, "opened", return_value=nullcontext((None, fs, part))),
              patch.object(commands_fs, "SCAN_DETECTORS", []),
              patch("analizator.worker.tasks.scan_index.SAVE_INTERVAL", 0)):
            with self.assertRaises(KeyboardInterrupt):
                commands_fs.cmd_scan(self.args)
            self.assertEqual([k for k, _ in self.results()], ["ioc_hash_match"])
            with redirect_stdout(StringIO()) as out:
                commands_fs.cmd_scan(self.args)
            self.assertEqual(json.loads(out.getvalue())["artifacts"], {"hashes": 2})
            self.assertEqual(json.loads(out.getvalue())["known_files"], 2)
        self.assertEqual(reads, ["/0.txt", "/1.txt", "/2.txt", "/2.txt", "/3.txt", "/4.txt"])
        self.assertEqual([k for k, _ in self.results()], ["ioc_hash_match"] * 2)
        self.assertEqual(read_known(self.args.case, Scope.of(str(self.image), 0)), {"/0.txt", "/4.txt"})

    def test_worker_resource_retry(self):
        from analizator.fsbackend import WorkerFs
        from analizator.imageio import RawImage
        from analizator.worker.supervisor import WorkerResult

        attempts = []

        def run(*args, params, on_artifact, sandbox, **kwargs):
            self.assertTrue(sandbox)
            attempts.append(params["detectors"])
            if len(attempts) == 1:
                self.assertGreater(params["index_bytes"], 0)
                on_artifact(Artifact("one", "one", "/a"))
                on_artifact(Artifact("worker.fs", "scan_progress", "/", None,
                                     {"phase": "complete", "name": "one", "warnings": []}))
                on_artifact(Artifact("two", "partial", "/b"))
                return WorkerResult("crashed", returncode=-9, signal=9, detail="SIGKILL")
            self.assertEqual(params["index_bytes"], 0)
            on_artifact(Artifact("two", "two", "/b"))
            on_artifact(Artifact("worker.fs", "scan_progress", "/", None,
                                 {"phase": "complete", "name": "two", "warnings": []}))
            return WorkerResult("ok")

        part = Partition(0, 0, 16384, "none", "")
        with (RawImage(self.args.image) as image,
              patch.object(commands_fs, "opened", return_value=nullcontext((image, WorkerFs(image, part), part))),
              patch.object(commands_fs, "SCAN_DETECTORS", [("one", "one"), ("two", "two")]),
              patch.object(fs_scan, "SIMPLE", {"one": ("one", ("run",)), "two": ("two", ("run",))}),
              patch("analizator.worker.supervisor.run_worker", run),
              patch("psutil.virtual_memory", return_value=SimpleNamespace(available=1 << 30)),
              patch.object(Path, "read_text", side_effect=OSError),
              redirect_stdout(StringIO()) as out):
            commands_fs.cmd_scan(self.args)
        self.assertEqual(attempts, [["one", "two"], ["two"]])
        self.assertEqual(json.loads(out.getvalue())["artifacts"], {"one": 1, "two": 1})
        self.assertEqual([k for k, _ in self.results()], ["one", "two"])

    def test_worker_policy_crash_no_retry(self):
        from analizator.fsbackend import WorkerFailed, WorkerFs
        from analizator.imageio import RawImage
        from analizator.worker.supervisor import WorkerResult

        def run(*args, on_artifact, **kwargs):
            for d in ({"phase": "plan", "files": 100, "bytes": 1000, "seconds": 1, "steps": ["signatures"]},
                      {"phase": "step", "step": 0, "files": 27, "bytes": 123}):
                on_artifact(Artifact("worker.fs", "scan_progress", "/", None, d))
            return WorkerResult("crashed", returncode=-31, signal=31, detail="SIGSYS")

        part = Partition(0, 0, 16384, "none", "")
        with (RawImage(self.args.image) as image,
              patch.object(commands_fs, "opened", return_value=nullcontext((image, WorkerFs(image, part), part))),
              patch("analizator.worker.supervisor.run_worker", side_effect=run) as worker,
              self.assertRaisesRegex(WorkerFailed, "SIGSYS.*last=signatures entries=27.*rc=-31")):
            commands_fs.cmd_scan(self.args)
        worker.assert_called_once()

    def test_disk_rescan(self):
        self.args.rescan = True
        self._disk(True)

    def test_disk(self):
        self._disk(False)

    def _disk(self, restart):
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
            if restart:
                self.assertEqual(calls, ["one", "two", "one", "two"])
                self.assertEqual([k for k, _ in self.results()], ["one", "one", "two"])
                return
            self.assertEqual(calls, ["one", "two", "two"])
            self.assertEqual([k for k, _ in self.results()], ["one", "two"])

    def test_disk_settings_change_does_not_duplicate_committed_findings(self):
        interrupted = True

        def scan_disk(dets, emit, *args, **kwargs):
            emit(Artifact("detect.signature", "disguised_executable_name", "/fake.pdf.exe",
                          123, {"offset": 1, "severity": "medium"}))
            kwargs["on_progress"]({"phase": "complete", "name": "signatures", "warnings": []})
            if interrupted:
                raise KeyboardInterrupt
            if "other" in dets:
                emit(Artifact("other", "second", "/fake.pdf.exe", 123))
            return []

        part = Partition(0, 0, 16384, "none", "")
        fs = SimpleNamespace(fs_type="mock", scan=scan_disk)
        with (patch.object(commands_fs, "opened", return_value=nullcontext((None, fs, part))),
              patch.object(commands_fs, "SCAN_DETECTORS", [("detect.signature", "signatures"), ("other", "other")]),
              redirect_stdout(StringIO())):
            with self.assertRaises(KeyboardInterrupt):
                commands_fs.cmd_scan(self.args)
            old_rows = self.results()
            self.assertEqual(len(old_rows), 1)
            interrupted = False
            self.args.no_other = True  # changes the input fingerprint and starts a fresh checkpoint
            commands_fs.cmd_scan(self.args)
        self.assertEqual(self.results()[:1], old_rows)
        self.assertEqual([k for k, _ in self.results()], ["disguised_executable_name"])

    def test_memory_rescan(self):
        self._memory(True)

    def test_memory(self):
        self._memory(False)

    def _memory(self, restart):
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
            self.args.rescan = restart
            with redirect_stdout(StringIO()) as out:
                commands_memory.cmd_memory_scan(self.args)
            resumed = self.results()
            self.assertEqual(json.loads(out.getvalue())["counts"]["memory_hit"], 6)
            self.assertEqual([json.loads(v)["count"] for k, v in resumed if k == "memory_url"], [6])
            self.args.case = str(self.root / "fresh.noindex")
            with redirect_stdout(StringIO()):
                commands_memory.cmd_memory_scan(self.args)
            if restart:
                self.assertEqual(offsets, [0, 0, 0])
                self.assertEqual(resumed[-len(self.results()):], self.results())
                return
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
