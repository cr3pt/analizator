"""R7.4 — compare committed results when the optional backend changes on resume."""
import hashlib
import json
import sqlite3
from contextlib import closing, nullcontext

import pytest

from analizator import commands_fs, scan_classification, scan_priority
from analizator.casedb import CaseDB
from analizator.cli import main
from analizator.contracts.types import FileEntry, Partition
from analizator.detect import hashlist
from analizator.fsbackend import InProcessFs
from analizator.plugins.standard import signatures
from analizator.worker.tasks import scan_index
from scripts.benchmark_full_scan import snapshot


@pytest.mark.parametrize("short", [False, True])
def test_resume_across_classification_backends(tmp_path, monkeypatch, capsys, short):
    kernels = [(scan_classification, "_file_hashes"), (hashlist, "_reference_keys"),
               (signatures, "_native_rules"), (scan_priority, "_path_key"),
               (scan_priority, "_contains_key")]
    variants = [("python", False, False), ("resume_python", True, False)]
    have_native = all(getattr(mod, attr) is not None for mod, attr in kernels)
    if have_native:
        variants.extend([("rust", False, True), ("to_python", True, False), ("to_rust", True, True)])
    source = tmp_path / "source.raw"
    bodies = {"/known.pdf": b"%PDF-1.6", "/alert.jpg": b"PK\x03\x04 content",
              "/next.png": b"%PDF-1.7".ljust(1024, b" "), "/large.zip": b"PK\x03\x04".ljust(1025, b" ")}
    source.write_bytes(b"".join(bodies.values()))
    db = tmp_path / "nsrl.db"
    digests = {p: hashlib.sha256(b).hexdigest() for p, b in bodies.items()}
    with closing(hashlist.HashDB(str(db))) as hashes:
        hashes.import_lines("nsrl", "good", [digests["/known.pdf"], digests["/large.zip"]])
        hashes.import_lines("ioc", "bad", [digests["/alert.jpg"], digests["/next.png"]])
    part = Partition(0, 0, source.stat().st_size, "none", "")
    monkeypatch.setattr(scan_index, "SAVE_INTERVAL", 0)
    monkeypatch.setattr(commands_fs, "SCAN_DETECTORS", [("detect.signature", "signatures")])

    class Files:
        fs_type = "ntfs"

        def walk(self, path="/"):
            for i, (name, data) in enumerate(bodies.items(), 1):
                yield FileEntry(name, i, "file", len(data))

        def read(self, path, offset, size):
            reads.append(path)
            if interrupt and len(reads) == 3:
                raise KeyboardInterrupt
            if short and path == "/alert.jpg":
                return b""
            return bodies[path][offset:offset + size]

    def run(native):
        with monkeypatch.context() as m:
            if not native:
                for mod, attr in kernels:
                    m.setattr(mod, attr, None)
            m.setattr(commands_fs, "opened", lambda _: nullcontext((None, InProcessFs(Files()), part)))
            return main(["scan", str(source), "--case", str(case), "--hashdb", str(db), "--json"])

    for label, interrupt, native in variants:
        case = tmp_path / label
        reads = []
        if interrupt:
            with pytest.raises(KeyboardInterrupt):
                run(label == "to_python")
            capsys.readouterr()
        assert run(native) == 0
        output = capsys.readouterr()
        summary = json.loads(output.out)
        assert output.err.count("/alert.jpg: classification hash: short read at 0") == int(short)
        assert bool(summary["errors"]) == short
        assert summary["known_files"] == 2 and summary["status"] == ("partial" if short else "complete")
        assert reads == (list(bodies)[:3] + list(bodies)[2:] if interrupt else list(bodies))
        with closing(sqlite3.connect(case / "case.db")) as conn:
            rows = conn.execute("""SELECT f.path, f.file_type, h.sha256, s.detector, s.state, s.reason
                FROM file_history_files f JOIN file_history_runs r USING(run_id)
                JOIN file_history_routes s USING(run_id, identity)
                LEFT JOIN file_history_hashes h USING(run_id, identity)
                WHERE r.status IN ('complete','partial') ORDER BY f.path, s.detector""").fetchall()
        with closing(CaseDB(str(case / "case.db"), readonly=True)) as saved:
            artifacts = saved.artifacts()
        assert {path.decode(): sha for path, _, sha, *_ in rows if sha is not None} == {
            p: sha for p, sha in digests.items() if not short or p != "/alert.jpg"}
        assert sum(a["kind"] == "ioc_hash_match" for a in artifacts) == (1 if short else 2)
        assert sum(a["kind"] == "extension_mismatch" for a in artifacts) == (1 if short else 2)
        assert {path.decode(): kind for path, kind, *_ in rows} == {
            "/known.pdf": "pdf", "/alert.jpg": "unavailable" if short else "zip",
            "/next.png": "pdf", "/large.zip": "zip"}
        if short:
            with pytest.raises(ValueError, match="verified full scan"):
                snapshot(case)
        elif label == "python":
            baseline = snapshot(case)
        else:
            assert snapshot(case) == baseline
        if label == "python":
            reference = rows, artifacts, summary["errors"]
        else:
            assert (rows, artifacts, summary["errors"]) == reference


def test_read_detail_requires_failed_digest():
    from types import SimpleNamespace

    from analizator.ipc.messages import MAX_STR

    entry = FileEntry("/test", 1, "file", 1)
    errors = []
    failed = scan_classification.read(SimpleNamespace(read=lambda *_: b""), entry, None, errors)
    assert scan_classification.unpack(failed, None).read_error == "short read at 0"
    del failed.data["read_error"]
    assert scan_classification.unpack(failed, None).read_error is None
    for invalid in [None, 42, "a" * (MAX_STR + 1)]:
        failed.data["read_error"] = invalid
        with pytest.raises(ValueError, match="classification read error"):
            scan_classification.unpack(failed, None)
    valid = scan_classification.read(SimpleNamespace(read=lambda *_: b"x"), entry, None, [])
    valid.data["read_error"] = "unexpected"
    with pytest.raises(ValueError, match="classification read error"):
        scan_classification.unpack(valid, None)


@pytest.mark.parametrize("stop", [None, 20, 35])
def test_unreadable_files_keep_one_alert_each(tmp_path, monkeypatch, capsys, stop):
    """The same damaged files must be visible regardless of the restart point."""
    source = tmp_path / "source.raw"
    source.write_bytes(bytes(4096))
    case = tmp_path / "case"
    db = tmp_path / "hashes.db"
    with closing(hashlist.HashDB(str(db))) as hashes:
        hashes.import_lines("nsrl", "good", [hashlib.sha256(b"known").hexdigest()])
    paths = [f"/broken-{i:02}.bin" for i in range(40)]
    reads = []

    class Files:
        fs_type = "ntfs"

        def walk(self, path="/"):
            for i, name in enumerate(paths, 1):
                yield FileEntry(name, i, "file", 512)

        def read(self, path, offset, size):
            reads.append(path)
            if stop is not None and len(reads) == stop + 1:
                raise KeyboardInterrupt
            return b""

    part = Partition(0, 0, source.stat().st_size, "none", "")
    monkeypatch.setattr(scan_index, "SAVE_INTERVAL", 0)
    monkeypatch.setattr(commands_fs, "SCAN_DETECTORS", [("detect.signature", "signatures")])
    monkeypatch.setattr(commands_fs, "opened", lambda _: nullcontext((None, InProcessFs(Files()), part)))
    args = ["scan", str(source), "--case", str(case), "--hashdb", str(db), "--json"]
    if stop is not None:
        with pytest.raises(KeyboardInterrupt):
            main(args)
        capsys.readouterr()
    assert main(args) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["status"] == "partial" and summary["known_files"] == 0
    assert summary["errors"] == len(paths) + 1  # per-file detail and one summary
    assert reads == (paths if stop is None else paths[:stop + 1] + paths[stop:])
    with closing(CaseDB(str(case / "case.db"), readonly=True)) as saved:
        alerts = saved.artifacts("file_digest_unreadable")
    assert len(alerts) == len(paths)
    assert [(a["source_path"], a["data"]["source_inode"]) for a in alerts] == [(p, i) for i, p in enumerate(paths, 1)]
