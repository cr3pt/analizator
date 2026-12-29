"""One initial content hash supplies alerts in a fused scan and its staged continuation."""
import hashlib
import io
import plistlib
import sqlite3
from contextlib import closing, nullcontext
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from analizator import commands_fs, file_scan_history, scan_priority
from analizator.cli import main
from analizator.contracts.types import FileEntry, Partition
from analizator.detect import clamav_lib
from analizator.detect.hashlist import HashDB
from analizator.fsbackend import InProcessFs, WorkerFs
from analizator.ipc import messages
from analizator.ipc.frames import write_frame
from analizator.plugins.standard import clamav_scan, persistence_launchd
from analizator.worker import supervisor
from analizator.worker.client import Channel
from analizator.worker.limits import Limits


def test_cache_exact_run_source_job_and_entry(tmp_path):
    path = tmp_path / "case.db"
    run, source, job = "run", "a" * 64, "scan:one"
    entry = FileEntry("/test", 42, "file", 123, True, 17)
    with closing(sqlite3.connect(path)) as db, db:
        file_scan_history.begin(db, run_id=run, source_id=source, job_key=job, detectors=["hashes"], origin={})
        file_scan_history.write(db, run, [
            file_scan_history.Record(entry, detector="hashes", state="checked", sha256="f" * 64),
            file_scan_history.Record(replace(entry, path="/test-other"), detector="hashes", state="failed"),
        ])
    cache = file_scan_history.DigestCache(path, run, source, job)
    identify = file_scan_history.content_identity
    with cache.open() as lookup:
        assert lookup(identify(entry)) == "f" * 64
        for changes in ({"path": "/test-other"}, {"size": 122}, {"inode": 43}, {"mtime_ns": None}, {"allocated": False}):
            assert lookup(identify(replace(entry, **changes))) is None
        assert lookup("../../not-an-identity") is None
    for changes in ({"source_id": "b" * 64}, {"job_key": "unrelated"}, {"run_id": "different"}):
        with replace(cache, **changes).open() as lookup:
            assert lookup(identify(entry)) is None


class Fs:
    fs_type = "ntfs"

    def __init__(self, bodies):
        self.bodies = bodies
        self.reads = []

    def walk(self, path="/"):
        return (FileEntry(p, i, "file", len(body)) for i, (p, body) in enumerate(self.bodies.items(), 1))

    def stat(self, path):
        return next((e for e in self.walk() if e.path == path), None)

    def read(self, path, offset, size):
        self.reads.append((path, offset, size))
        return self.bodies[path][offset:offset + size]


class FakeEngine:
    version = "test"
    signatures = 1

    def __init__(self, *_):
        pass

    def scan(self, data, name):
        return "Test.Match" if data.startswith(b"<?xml") else None

    def close(self):
        pass


def test_fused_cli_reuses_for_matches_and_resumes_without_hashing_again(monkeypatch, tmp_path, capsys):
    source = tmp_path / "volume.img"
    source.write_bytes(b"fixture")
    case, refs = tmp_path / "case", tmp_path / "refs.db"
    known, unknown = "/Library/LaunchAgents/a.plist", "/Library/LaunchAgents/b.plist"
    fs = Fs({p: plistlib.dumps({"Label": p.split("/")[-1][:-6], "Program": "/usr/bin/true"})
             for p in (known, unknown)})
    expected = {p: hashlib.sha256(body).hexdigest() for p, body in fs.bodies.items()}
    with closing(HashDB(str(refs))) as hashes:
        hashes.import_lines("NSRL", "good", [expected[known]])
    signature_dir = tmp_path / "signatures"
    signature_dir.mkdir()
    cfg = {"lib": str(tmp_path / "clamav.so"), "db": str(signature_dir), "max_size": 1 << 20}
    monkeypatch.setattr(commands_fs, "_clamav", lambda *_: (cfg, {"dir": str(signature_dir)}))
    monkeypatch.setattr(commands_fs, "SCAN_DETECTORS", [("detect.launchd", "launchd")])
    monkeypatch.setattr(commands_fs, "opened",
                        lambda _: nullcontext((None, InProcessFs(fs), Partition(0, 0, 7, "none", ""))))
    monkeypatch.setattr(clamav_lib, "Engine", FakeEngine)
    from analizator.worker.bootstrap import TMP_ENV

    monkeypatch.setenv(TMP_ENV, str(tmp_path))
    mock_digest = Mock(side_effect=AssertionError("detector must not hash again"))
    monkeypatch.setattr(clamav_scan, "sha256", mock_digest)
    mock_launchd = Mock(side_effect=AssertionError("launchd must not hash again"))
    monkeypatch.setattr(persistence_launchd, "hashlib", SimpleNamespace(sha256=mock_launchd))

    args = ["scan", str(source), "--case", str(case), "--hashdb", str(refs), "--clamav", "fake"]
    assert main([*args, "--gui-nsrl-review"]) == 0
    key = scan_priority.review_key(capsys.readouterr().out.splitlines())
    assert key
    with closing(sqlite3.connect(case / "case.db")) as db:
        assert set(row[0] for row in db.execute("SELECT source_path FROM artifacts")) == {unknown}
    fs.reads.clear()
    assert main([*args, "--gui-nsrl-resume", key]) == 0
    assert {p for p, *_ in fs.reads} == {known}  # no second inventory hash read of unknown content
    mock_digest.assert_not_called()
    mock_launchd.assert_not_called()
    from analizator.casedb import CaseDB

    with closing(CaseDB(str(case / "case.db"), readonly=True)) as db:
        artifacts = db.artifacts()
        assert len(artifacts) == 4
        assert all(row["data"]["sha256"] == expected[row["source_path"]] for row in artifacts)


def test_absent_digest_hashes_only_matching_bytes(monkeypatch, tmp_path):
    fs = Fs({"/clean": b"clean", "/match": b"<?xml matched"})
    expected = hashlib.sha256(b"<?xml matched").hexdigest()
    monkeypatch.setattr(clamav_lib, "Engine", FakeEngine)
    compute = Mock(wraps=hashlib.sha256)
    monkeypatch.setattr(clamav_scan, "sha256", compute)
    cache = Mock(return_value=None)
    arts = list(clamav_scan.scan_clamav(fs, fs.walk(), {"lib": "/l", "db": "/d"}, [], str(tmp_path), cached_sha256=cache))
    assert [(a.source_path, a.data["sha256"]) for a in arts] == [("/match", expected)]
    compute.assert_called_once_with(b"<?xml matched")
    assert cache.call_args.args[0].path == "/match"
    assert cache.call_count == 1


@pytest.mark.parametrize("authorized", [False, True])
def test_cached_sha_protocol_lookup_requires_authorized_parent_sink(authorized):
    ident, digest = "a" * 64, "b" * 64
    stream = io.BytesIO()
    for msg in (messages.Hello("scan", "test"), messages.CachedSha256(1, ident), messages.Done()):
        write_frame(stream, messages.encode(msg))
    child = SimpleNamespace(stdin=io.BytesIO(), stdout=io.BytesIO(stream.getvalue()))
    guard = Mock()
    lookup = Mock(return_value=digest)
    result = supervisor._pump(child, guard, Limits(), supervisor._Sinks(
        lambda _: pytest.fail("not an evidence read"), on_cached_sha256=lookup if authorized else None))
    child.stdin.seek(0)
    if authorized:
        assert result[3] is True and not result[4]
        assert Channel(child.stdin, io.BytesIO()).cached_sha256(ident) == digest
        lookup.assert_called_once_with(ident)
    else:
        assert not result[3] and "not enabled" in result[4]
        lookup.assert_not_called()
        guard.kill.assert_called_once_with("protocol")


def test_ipc_rejects_bad_identity_and_worker_result():
    with pytest.raises(messages.ProtocolError):
        messages.decode(messages.encode(messages.CachedSha256(1, "../abc")), messages.WORKER_TO_PARENT)
    with pytest.raises(messages.ProtocolError):
        messages.decode(messages.encode(messages.CachedSha256Result(1, "b" * 64)), messages.WORKER_TO_PARENT)


def test_worker_opt_in_scoped_to_priority_detectors(monkeypatch, tmp_path):
    called = []

    class Cache:
        def open(self):
            return nullcontext(lambda _: "a" * 64)

    def fake_run(task, limits, handler, *, params, **kwargs):
        called.append(("scan_cached_sha256" in params, "on_cached_sha256" in kwargs))
        return supervisor.WorkerResult("ok")

    path = tmp_path / "fixture.img"
    path.write_bytes(b"x")
    from analizator.imageio import open_image

    monkeypatch.setattr(supervisor, "run_worker", fake_run)
    with closing(open_image(str(path))) as image:
        fs = WorkerFs(image, Partition(0, 0, 1, "none", ""))
        fs.digest_cache = Cache()
        fs._run({"op": "scan", "detectors": ["launchd"], "priority_phase": "unrecognized"})
        fs._run({"op": "scan", "detectors": ["evtx"], "priority_phase": "unrecognized"})
        fs._run({"op": "scan", "detectors": ["launchd"]})
    assert called == [(True, True), (False, False), (False, False)]


def test_launchd_short_read_does_not_reuse_digest_of_full_file():
    path = "/Library/LaunchAgents/a.plist"
    raw = plistlib.dumps({"Label": "a", "Program": "/usr/bin/true"})
    fs = Fs({path: raw})
    entry = replace(next(fs.walk()), size=len(raw) + 99)
    lookup = Mock(return_value="f" * 64)
    errors = []
    assert list(persistence_launchd.scan_launchd(fs, [entry], errors, cached_sha256=lookup)) == []
    assert errors == [f"{path}: incomplete launchd plist read"]
    lookup.assert_not_called()


def test_worker_rejects_digest_cache_without_an_eligible_priority_pass():
    from analizator.worker.tasks.fs import TaskParamsError, validate

    params = {"op": "scan", "size": 1, "scan_cached_sha256": True}
    with pytest.raises(TaskParamsError):
        validate({**params, "detectors": ["evtx"], "priority_phase": "recognized"})
    with pytest.raises(TaskParamsError):
        validate({**params, "detectors": ["launchd"]})
    assert validate({**params, "detectors": ["launchd"], "priority_phase": "recognized"})["scan_cached_sha256"]
