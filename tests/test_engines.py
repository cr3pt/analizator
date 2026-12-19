import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase, skipUnless
from unittest.mock import patch

from analizator.audit import AuditLog, verify
from analizator.casedb import CaseDB
from analizator.commands_correlate import _run_one
from analizator.detect import engines
from analizator.gui.jobs import engine_job

IMAGE = "sha256:" + "a" * 64
EVTX = b"ElfFile\0" + bytes(4088)
HIT = b'{"RuleTitle":"test","Computer":"host","Level":"high"}\n'


class TestEngines(TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.origin = self.folder / "case file.evtx"
        self.origin.write_bytes(EVTX)
        self.source = tempfile.TemporaryFile(dir=self.folder)
        self.addCleanup(self.source.close)
        self.digest = engines.snapshot(self.origin, self.source)
        db = CaseDB(":memory:")
        self.addCleanup(db.close)
        self.case = SimpleNamespace(dir=self.folder, db=db, examiner="test",
                                    audit=AuditLog(str(self.folder / "audit.jsonl")))

    def test_snapshot_and_gui(self):
        self.assertEqual(self.digest, hashlib.sha256(EVTX).hexdigest())
        self.assertEqual(engine_job("A", "B", "all", str(self.origin)).args,
                         ("run-detections", "--case", "A", "--examiner", "B", "--engine", "all",
                          "--input", str(self.origin)))
        with patch.object(engines, "MAX_INPUT", 4095), self.assertRaises(ValueError):
            engines.snapshot(self.origin, io.BytesIO())
        for data in (b"", b"ElfFile\0", bytes(4096)):
            self.origin.write_bytes(data)
            with self.assertRaises(ValueError):
                engines.snapshot(self.origin, io.BytesIO())

    def test_profiles(self):
        for engine, expected in (("chainsaw", "chainsaw hunt"), ("hayabusa", "dfir-timeline"),
                                 ("zircolite", "zircolite.py")):
            args = engines.arguments(engine, IMAGE, "test", 42)
            for flag in ("--network=none", "--read-only", "--cap-drop=ALL", "--pull=never", IMAGE):
                self.assertIn(flag, args)
            self.assertIn(expected, args[-1])
            self.assertNotIn(str(self.origin), args)
            self.assertNotIn("--mount", args)
        with self.assertRaises(ValueError):
            engines.image_id(["docker"], "--help")
        with patch.dict(os.environ, DOCKER_HOST="tcp://example.org:1234"), patch.object(
            engines.shutil, "which", return_value="/usr/bin/docker"
        ), self.assertRaises(ValueError):
            engines.docker_command()

    @skipUnless(os.name == "posix", "container script needs a POSIX shell")
    def test_container_scripts(self):
        for engine in engines.IMAGES:
            for legacy in (False, True) if engine == "hayabusa" else (False,):
                with self.subTest(engine=engine, legacy=legacy), tempfile.TemporaryDirectory() as work:
                    script = engines.arguments(engine, IMAGE, "test", 42)[-1].replace("/tmp/", "./")
                    executable = "python3" if engine == "zircolite" else engine
                    # Shell function stands in for the executable inside the image.
                    fake = executable + """() {
    if [ "$2" = "--help" ]; then return LEGACY; fi
    echo "$@" > argv
    echo '[]' > results.json
    echo diagnostic
}
"""
                    proc = subprocess.run(["/bin/sh", "-c", fake.replace("LEGACY", str(int(legacy))) + script],
                                          input=EVTX, capture_output=True, cwd=work, check=True)
                    self.assertEqual(proc.stdout, b"[]\n")
                    self.assertEqual(Path(work, "input.evtx").read_bytes(), EVTX)
                    args = Path(work, "argv").read_text()
                    self.assertIn("./input.evtx", args)
                    self.assertIn("-o ./results.json", args)
                    if engine == "hayabusa":
                        self.assertIn("json-timeline" if legacy else "dfir-timeline", args)

    def test_process_io(self):
        client = [sys.executable, "-c", "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())"]
        for engine in engines.IMAGES:
            self.assertEqual(engines.execute(client, engine, IMAGE, self.source, 5), EVTX)
        with patch.object(engines, "MAX_BYTES", 32), self.assertRaisesRegex(ValueError, "exceeds"):
            engines.execute(client, "hayabusa", IMAGE, self.source, 5)
        for code in (1, 124):
            with self.assertRaises(RuntimeError):
                engines.execute([sys.executable, "-c", f"raise SystemExit({code})"],
                                "chainsaw", IMAGE, self.source, 5)

    def run_report(self, raw, engine="hayabusa"):
        with patch.object(engines, "docker_command", return_value=["docker"]), patch.object(
            engines, "image_id", return_value=IMAGE
        ), patch.object(engines, "execute", return_value=raw):
            return _run_one(self.case, self.source, engine, "test", 10, self.origin, self.digest)

    def test_import_and_replay(self):
        one = self.run_report(HIT)
        self.assertEqual(one["stored"], 1)
        self.assertEqual(Path(one["report"]).read_bytes(), HIT)
        self.assertEqual(self.run_report(HIT)["stored"], 0)
        self.assertEqual(self.origin.read_bytes(), EVTX)
        self.assertEqual(len(self.case.db.artifacts()), 1)
        audit = self.folder / "audit.jsonl"
        self.assertTrue(verify(str(audit)).ok)
        last = json.loads(audit.read_text().splitlines()[-1])["event"]
        self.assertEqual(last["details"]["image_id"], IMAGE)
        self.assertEqual(last["details"]["input_sha256"], self.digest)

    def test_empty_invalid_and_tampered(self):
        self.assertEqual(self.run_report(b"[]", "chainsaw")["found"], 0)
        self.assertEqual(self.run_report(b"")["found"], 0)
        self.assertIn("error", self.run_report(b"{"))
        self.assertIn("error", self.run_report(b"", "zircolite"))
        report = self.run_report(HIT)["report"]
        Path(report).write_bytes(b"modified")
        self.assertIn("error", self.run_report(HIT))
        self.assertEqual(Path(report).read_bytes(), b"modified")
        self.assertTrue(verify(str(self.folder / "audit.jsonl")).ok)


def test_cli_partial_failure_and_broken_audit(tmp_path, capsys):
    from analizator.cli import main
    from analizator.commands import Case

    folder = tmp_path / "host.noindex"
    Case(str(folder), "examiner", False).close()
    source = tmp_path / "test.evtx"
    source.write_bytes(EVTX)
    args = ["run-detections", "--case", str(folder), "--engine", "all", "--input", str(source), "--json"]
    with patch.object(engines, "docker_command", return_value=["docker"]), patch.object(
        engines, "image_id", return_value=IMAGE
    ), patch.object(engines, "execute", side_effect=[HIT, RuntimeError("unavailable"), b"[]"]) as run:
        assert main(args) == 1
        data = json.loads(capsys.readouterr().out)
        assert data["runs"][0]["stored"] == 1
        assert data["runs"][1]["error"] == "unavailable"
        assert data["runs"][2]["found"] == 0
        assert run.call_count == 3
        assert verify(str(folder / "audit.jsonl")).ok
        (folder / "audit.jsonl").write_text("broken\n", encoding="utf-8")
        assert main(args) == 3
        assert run.call_count == 3
