"""NSRL changes scan order, not coverage. Use benign fixtures and the real CLI/checkpoints."""
import hashlib
import json
from contextlib import closing, nullcontext

import pytest

from analizator import commands_fs, scan_priority
from analizator.casedb import CaseDB
from analizator.cli import main
from analizator.contracts.types import Artifact, FileEntry, Partition
from analizator.detect.hashlist import HashDB
from analizator.fsbackend import InProcessFs, WorkerFs
from analizator.gui import jobs
from analizator.plugins.standard import clamav_scan, windows_evtx, yara_scan
from analizator.plugins.standard import signatures as file_signatures
from analizator.worker.bootstrap import TMP_ENV
from analizator.worker.tasks.fs import TaskParamsError, validate


@pytest.mark.parametrize("interrupt", [False, True])
@pytest.mark.parametrize("explicit_preliminary", [False, True])
def test_hash_scan_finishes_unknown_files_before_revisiting_only_known(tmp_path, monkeypatch, capsys,
                                                                      interrupt, explicit_preliminary):
    pytest.importorskip("yara_x")
    image = tmp_path / "source.raw"
    image.write_bytes(b"synthetic volume")
    case = tmp_path / "case.noindex"
    db = tmp_path / "nsrl.db"
    # The EVTX parser is stubbed, but its real candidate filter runs before the stub.
    known, unknown, disputed = "/known.evtx", "/unknown.evtx", "/conflicting.evtx"
    bodies = {path: f"benign marker {i}".encode().ljust(4096, b"\0")
              for i, path in enumerate((known, unknown, disputed))}
    hits = {p: hashlib.sha256(data).hexdigest() for p, data in bodies.items()}
    with closing(HashDB(str(db))) as hashes:
        hashes.import_lines("nsrl", "good", [hits[known], hits[disputed]])
        hashes.import_lines("test-only", "bad", [hits[disputed]])
    entries = [FileEntry(p, i + 1, "file", len(data)) for i, (p, data) in enumerate(bodies.items())]
    rules = tmp_path / "benign.yar"
    rules.write_text('rule benign { strings: $text = "benign marker" condition: $text }')
    signatures = tmp_path / "clam"
    signatures.mkdir()
    events = []
    current = ""
    hash_walk = []
    real_yara = yara_scan.scan_yara

    class Files:
        fs_type = "ntfs"

        def walk(self, path="/"):
            for entry in entries:
                if current == "hash":
                    hash_walk.append(("entry", entry.path))
                yield entry

        def read(self, path, offset, size):
            if current == "hash":
                events.append((current, path))
                hash_walk.append(("read", path))
            return bodies[path][offset:offset + size]

    class Traced(InProcessFs):
        def digests(self, *args, **kwargs):
            nonlocal current
            current = "hash"
            try:
                return super().digests(*args, **kwargs)
            finally:
                current = ""

        def scan(self, *args, **kwargs):
            if kwargs.get("priority", ("",))[0] == "recognized" and interrupt and not stopped:
                stopped.append(True)
                raise KeyboardInterrupt
            return super().scan(*args, **kwargs)

    def trace_entries(engine):
        def scan(_fs, selected, _errors=None, **_):
            events.extend((engine, e.path) for e in selected)
            return iter(())

        return scan

    def fake_clam(_fs, selected, _config, _errors, _tmp, **_):
        for e in selected:
            events.append(("clam", e.path))
            yield Artifact("detect.clamav", "test_match", e.path)

    def traced_yara(fs, selected, *args, **kwargs):
        def trace():
            for e in selected:
                events.append(("yara", e.path))
                yield e

        yield from real_yara(fs, trace(), *args, **kwargs)

    stopped = []
    fs = Traced(Files())
    part = Partition(0, 0, image.stat().st_size, "none", "")
    monkeypatch.setattr(commands_fs, "opened", lambda _a: nullcontext((None, fs, part)))
    monkeypatch.setattr(commands_fs, "SCAN_DETECTORS", [("detect.signature", "signatures"), ("windows.evtx", "evtx")])
    monkeypatch.setattr(file_signatures, "scan_signatures", trace_entries("signature"))
    lookup = HashDB.lookup_digests

    def trace_lookup(hdb, digests):
        events.append(("lookup", next(p for p, sha in hits.items() if sha == digests.sha256)))
        return lookup(hdb, digests)

    monkeypatch.setattr(HashDB, "lookup_digests", trace_lookup)
    monkeypatch.setattr(windows_evtx, "scan_evtx", trace_entries("evtx"))
    monkeypatch.setattr(commands_fs, "_clamav", lambda spec, _limit: ({}, {"dir": str(signatures)}) if spec else None)
    monkeypatch.setattr(clamav_scan, "scan_clamav", fake_clam)
    monkeypatch.setattr(yara_scan, "scan_yara", traced_yara)
    monkeypatch.setenv(TMP_ENV, str(tmp_path))
    args = ["scan", str(image), "--case", str(case), "--hashdb", str(db), "--yara", str(rules),
            "--clamav", str(signatures), "--progress", "--json"]
    if explicit_preliminary:
        args.append("--preliminary")
    if interrupt:
        with pytest.raises(KeyboardInterrupt):
            main(args)
        with closing(CaseDB(str(case / "case.db"), readonly=True)) as partial:
            assert {a["source_path"] for a in partial.artifacts()} == {unknown, disputed}
    assert main(args) == 0
    output = capsys.readouterr()
    assert "counting files" not in output.err
    assert "hashes · 0 entries" in output.err
    assert "preliminary: first analysis ready" in output.err
    assert output.err.index("preliminary: first analysis ready") < output.err.index("preliminary: recognized files")
    data = json.loads(output.out)
    assert data["known_files"] == 1
    assert data["preliminary_scan"] == {"deferred": 1, "limit_exceeded": False}
    assert data["yara_coverage"]["files_scanned"] == 3
    assert data["yara_coverage"]["bytes_scanned"] == sum(map(len, bodies.values()))
    expected = [(op, path) for path in bodies for op in ("entry", "read")]
    assert hash_walk == expected
    assert events[:9] == [(op, path) for path in bodies for op in ("hash", "lookup", "signature")]
    assert events[9:] == [
        ("evtx", unknown), ("evtx", disputed),
        ("clam", unknown), ("clam", disputed), ("yara", unknown), ("yara", disputed),
        ("evtx", known), ("clam", known), ("yara", known),
    ]
    assert image.read_bytes() == b"synthetic volume"
    with closing(CaseDB(str(case / "case.db"), readonly=True)) as recorded:
        assert sum(a["kind"] == "yara_match" for a in recorded.artifacts()) == 3
        assert sum(a["kind"] == "test_match" for a in recorded.artifacts()) == 3
        assert sum(a["kind"] == "ioc_hash_match" for a in recorded.artifacts()) == 1


@pytest.mark.parametrize("condition", ["normal", "interrupted", "missing", "malformed", "unreadable"])
def test_review_checkpoint_separates_passes_and_rejects_changed_inputs(
        tmp_path, monkeypatch, capsys, condition):
    from analizator.scan_live import CHANNEL

    live = "hits-" + "0" * 32 + ":"
    source = tmp_path / "source.raw"
    source.write_bytes(b"synthetic volume")
    case = tmp_path / "case"
    db = tmp_path / "nsrl.db"
    bodies = {"/known.evtx": b"installed file".ljust(4096, b"\0"),
              "/unknown.evtx": b"unrecognized file".ljust(4096, b"\0")}
    with closing(HashDB(str(db))) as hashes:
        hashes.import_lines("nsrl", "good", [hashlib.sha256(bodies["/known.evtx"]).hexdigest()])
    events, reads = [], []

    class Files:
        fs_type = "ntfs"

        def walk(self, path="/"):
            for i, (name, data) in enumerate(bodies.items(), 1):
                yield FileEntry(name, i, "file", len(data))

        def read(self, path, offset, size):
            reads.append((path, offset, size))
            if condition == "unreadable" and path == "/known.evtx":
                raise OSError("fixture: unreadable")
            return bodies[path][offset:offset + size]

    def detect(_fs, selected, _errors):
        for e in selected:
            events.append(e.path)
            yield Artifact("windows.evtx", "test_marker", e.path)

    fs = InProcessFs(Files())
    part = Partition(0, 0, source.stat().st_size, "none", "")
    monkeypatch.setattr(commands_fs, "opened", lambda _a: nullcontext((None, fs, part)))
    monkeypatch.setattr(commands_fs, "SCAN_DETECTORS", [("windows.evtx", "evtx")])
    monkeypatch.setattr(windows_evtx, "scan_evtx", detect)
    args = ["scan", str(source), "--case", str(case), "--hashdb", str(db)]
    if condition == "unreadable":
        monkeypatch.setenv(CHANNEL, live)
    assert main([*args, "--gui-nsrl-review"]) == 0
    first = capsys.readouterr()
    key = scan_priority.review_key(first.out.splitlines())
    if condition == "unreadable":
        assert key and events == ["/known.evtx", "/unknown.evtx"]
        rows = [json.loads(line[len(live):]) for line in first.err.splitlines() if line.startswith(live)]
        assert ["high", "file_digest_unreadable", "/known.evtx"] in [row[:3] for row in rows]
        assert main([*args, "--gui-nsrl-resume", key]) == 0
        assert "status=partial" in capsys.readouterr().out
        assert len(reads) == 2
        return
    assert key and events == ["/unknown.evtx"]
    with closing(CaseDB(str(case / "case.db"), readonly=True)) as partial:
        assert [art["source_path"] for art in partial.artifacts()] == ["/unknown.evtx"]
    assert main([*args, "--gui-nsrl-resume", "scan:" + "0" * 64]) == 1
    assert "checkpoint no longer matches" in capsys.readouterr().err
    assert events == ["/unknown.evtx"]
    assert len(reads) == 2  # one initial pass; the test detector itself doesn't read bytes
    if condition in ("missing", "malformed"):
        monkeypatch.setenv(CHANNEL, live)
        with closing(CaseDB(str(case / "case.db"))) as record, record._db:
            if condition == "missing":
                record._db.execute("DELETE FROM file_history_hashes WHERE sha256=?",
                                   (hashlib.sha256(bodies["/known.evtx"]).hexdigest(),))
            else:
                record._db.execute("UPDATE file_history_hashes SET sha256=? WHERE sha256=?",
                                   ("z" * 64, hashlib.sha256(bodies["/known.evtx"]).hexdigest()))
        for _attempt in range(2):
            assert main([*args, "--gui-nsrl-resume", key]) == 1
            reply = capsys.readouterr()
            live_rows = [json.loads(line[len(live):]) for line in reply.err.splitlines() if line.startswith(live)]
            assert ["high", "file_digest_integrity", "/known.evtx"] in [row[:3] for row in live_rows]
            assert "SHA-256 integrity error" in reply.err and "status=complete" not in reply.out
        assert events == ["/unknown.evtx"] and len(reads) == 2
        with closing(CaseDB(str(case / "case.db"), readonly=True)) as record:
            alerts = [art for art in record.artifacts() if art["kind"] == "file_digest_integrity"]
            assert len(alerts) == 1
            assert alerts[0]["data"]["severity"] == "high"
        return
    if condition == "interrupted":
        def stop(*_a, **_kw):
            raise OSError("interrupted audit finalization")

        with monkeypatch.context() as patch:
            patch.setattr(commands_fs, "_audit_disk_done", stop)
            assert main([*args, "--gui-nsrl-resume", key]) == 1
        assert "interrupted audit finalization" in capsys.readouterr().err
    assert main([*args, "--gui-nsrl-resume", key]) == 0
    assert len(reads) == 2  # Stage 3 and finalization recovery never redo the hash pass
    assert "status=complete" in capsys.readouterr().out
    assert events == ["/unknown.evtx", "/known.evtx"]
    assert main([*args, "--hashdb-last"]) == 0
    assert events[-2:] == ["/known.evtx", "/unknown.evtx"]


def test_worker_gets_only_bounded_path_keys_and_validates_second_phase(monkeypatch):
    fs = WorkerFs(None, Partition(0, 0, 123, "none", ""))
    order = scan_priority.KnownOrder()
    order.add("/ordinary")
    packed = order.pack()
    captured = []
    monkeypatch.setattr(fs, "_run", lambda params, **kwargs: captured.append((params, kwargs)) or [])
    assert fs.scan(["yara"], lambda _: None, b"fixture", priority=("recognized", packed)) == []
    params, kwargs = captured[0]
    assert validate({**params, "size": 123})["priority_phase"] == "recognized"
    assert kwargs["files"][scan_priority.FILE] == packed and b"/ordinary" not in packed
    with pytest.raises(TaskParamsError):
        validate({**params, "size": 123, "detectors": ["mft"]})
    with pytest.raises(ValueError):
        scan_priority.unpack(packed[:-1])


def test_priority_spill_preserves_both_passes(monkeypatch):
    import sqlite3

    monkeypatch.setattr(scan_priority, "MEMORY_KEYS", 1)
    paths = [FileEntry(f"/{n}", n, "file", 3) for n in range(3)]
    with closing(sqlite3.connect(":memory:")) as db:
        order = scan_priority.KnownOrder(db)
        for entry in (paths[1], paths[0], paths[1]):
            order.add(entry.path)
        packed = order.pack()
        assert len(packed) == 2 * scan_priority.KEY_BYTES
        keys = scan_priority.unpack(packed)
        assert list(scan_priority.select(paths, keys, "unrecognized")) == paths[2:]
        assert list(scan_priority.select(paths, keys, "recognized")) == paths[:2]


def test_scan_job_can_opt_into_preliminary():
    t = jobs.Target("source.raw")
    assert "--preliminary" not in jobs.scan_job("case.noindex", t, [], hashdb="installed").args
    assert "--preliminary" in jobs.scan_job("case.noindex", t, [], hashdb="installed", preliminary=True).args
    with pytest.raises(ValueError, match="hash database"):
        jobs.scan_job("case.noindex", t, [], preliminary=True)


def test_worker_digest_can_stream_without_pre_count(monkeypatch):
    fs = WorkerFs(None, Partition(0, 0, 123, "none", ""))
    captured = []
    monkeypatch.setattr(fs, "_run", lambda params, **kwargs: captured.append(params) or [])
    assert fs.digests(123, lambda _: None, count_first=False) == []
    params = {**captured[0], "size": 123}
    assert validate(params)["count_first"] is False
    with pytest.raises(TaskParamsError):
        validate({**params, "count_first": 0})
    with pytest.raises(TaskParamsError):
        validate({**params, "op": "scan"})

def test_nsrl_snapshot_fingerprint_detects_changes_in_sqlite_wal(tmp_path):
    import sqlite3

    from analizator.scan_resume import fingerprint, sqlite_fingerprint

    path = str(tmp_path / "nsrl.db")
    with closing(sqlite3.connect(path)) as writer:
        assert writer.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
        writer.execute("CREATE TABLE example (name TEXT)")
        writer.commit()
        original_main = fingerprint(path)
        original_db = sqlite_fingerprint(path)
        writer.execute("INSERT INTO example VALUES ('second snapshot')")
        writer.commit()
        assert fingerprint(path) == original_main
        assert sqlite_fingerprint(path) != original_db

def test_nsrl_snapshot_fingerprint_accepts_empty_wal_created_by_reader(tmp_path):
    import sqlite3

    from analizator.scan_resume import sqlite_fingerprint

    db = tmp_path / "nsrl.db"
    with closing(sqlite3.connect(db)) as writer:
        assert writer.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
        writer.execute("CREATE TABLE example (name TEXT)")
        writer.commit()
    assert not db.with_name("nsrl.db-wal").exists()
    before = sqlite_fingerprint(str(db))
    with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as reader:
        assert reader.execute("SELECT count(*) FROM example").fetchone() == (0,)
        assert sqlite_fingerprint(str(db)) == before


def test_fused_cursor_never_rereads_confirmed_prefix_and_retains_types(tmp_path, monkeypatch, capsys):
    import sqlite3

    from analizator.worker.tasks import scan_index

    source = tmp_path / "source.raw"
    source.write_bytes(b"synthetic volume")
    case = tmp_path / "case"
    db = tmp_path / "nsrl.db"
    bodies = {"/first": b"%PDF-1.6", "/next": b"PK\x03\x04 content"}
    with closing(HashDB(str(db))) as hashes:
        hashes.import_lines("nsrl", "good", [hashlib.sha256(bodies["/first"]).hexdigest()])
    trace = []
    interrupted = False

    class Files:
        fs_type = "ntfs"

        def walk(self, path="/"):
            for i, (name, data) in enumerate(bodies.items(), 1):
                yield FileEntry(name, i, "file", len(data))

        def read(self, path, offset, size):
            nonlocal interrupted
            trace.append((path, offset, size))
            if path == "/next" and not interrupted:
                interrupted = True
                raise KeyboardInterrupt
            return bodies[path][offset:offset + size]

    fs = InProcessFs(Files())
    part = Partition(0, 0, source.stat().st_size, "none", "")
    monkeypatch.setattr(scan_index, "SAVE_INTERVAL", 0)
    monkeypatch.setattr(commands_fs, "opened", lambda _a: nullcontext((None, fs, part)))
    monkeypatch.setattr(commands_fs, "SCAN_DETECTORS", [("detect.signature", "signatures")])
    args = ["scan", str(source), "--case", str(case), "--hashdb", str(db), "--json", "--progress"]
    with pytest.raises(KeyboardInterrupt):
        main(args)
    assert main(args) == 0
    assert "known_files" in capsys.readouterr().out
    assert trace == [("/first", 0, 8), ("/next", 0, 12), ("/next", 0, 12)]
    with closing(sqlite3.connect(case / "case.db")) as conn:
        rows = list(conn.execute("""SELECT f.path, f.file_type, s.reason, h.sha256
            FROM file_history_files f JOIN file_history_runs r USING(run_id)
            JOIN file_history_routes s ON s.run_id=f.run_id AND s.identity=f.identity
            JOIN file_history_hashes h ON h.run_id=f.run_id AND h.identity=f.identity
            WHERE r.status='complete' AND s.detector='hashes' ORDER BY f.path"""))
    assert rows == [(b"/first", "pdf", "reference_known", hashlib.sha256(bodies["/first"]).hexdigest()),
                    (b"/next", "zip", "digest_saved", hashlib.sha256(bodies["/next"]).hexdigest())]


def test_fused_file_above_hash_limit_reads_only_a_header_and_is_not_known():
    from analizator.scan_classification import annotate, read, unpack

    calls = []

    class Fs:
        def read(self, path, offset, size):
            calls.append((path, offset, size))
            return b"%PDF-" + bytes(size - 5)

    e = FileEntry("/unknown.bin", 1, "file", 100_000)
    issues = []
    packet = unpack(read(Fs(), e, 4096, issues), 4096)
    assert calls == [(e.path, 0, 512)] and not issues
    assert packet.digest is None and packet.hash_reason == "file_limit"
    info = []
    from types import SimpleNamespace

    result, = annotate(packet, SimpleNamespace(record=lambda _entry, **attrs: info.append(attrs)))
    assert info[-1]["file_type"] == result.data["detected"] == "pdf"


def test_fused_short_stream_may_classify_header_but_cannot_supply_a_hash():
    from types import SimpleNamespace

    from analizator.scan_classification import annotate, read, unpack

    prefix = b"%PDF-1.6" + bytes(504)
    opened = []

    class Fs:
        def stream_chunks(self, path, length, _chunk):
            opened.append((path, length))
            yield prefix

    e = FileEntry("/document.bin", 1, "file", 800)
    warnings = []
    packet = unpack(read(Fs(), e, 4096, warnings), 4096)
    assert opened == [(e.path, 800)]
    assert packet.digest is None and packet.hash_reason == "read"
    assert warnings and "short read" in warnings[0]
    seen = []
    list(annotate(packet, SimpleNamespace(record=lambda _entry, **attrs: seen.append(attrs))))
    assert seen[-1]["file_type"] == "pdf"
