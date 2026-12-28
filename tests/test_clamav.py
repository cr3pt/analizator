# FILE: tests/test_clamav.py
"""T-046: ClamAV (host libclamav via ctypes) in the sandboxed worker, CLI and rules store."""
import importlib.util
import io
import json
import os
import shutil
import subprocess
import zipfile

import pytest

from analizator.contracts.types import FileEntry
from analizator.detect import clamav_lib
from analizator.plugins.standard import clamav_scan

MARKER = b"ANALIZATOR-CLAMAV-TEST"
NDB = f"Analizator.Test.Body:0:*:{MARKER.hex()}\n"
SIG = "Analizator.Test.Body.UNOFFICIAL"


def _lib():
    try:
        return clamav_lib.find_library()
    except clamav_lib.ClamAVUnavailable:
        return None


needs_clamav = pytest.mark.skipif(_lib() is None, reason="libclamav not installed")
needs_image = pytest.mark.skipif(importlib.util.find_spec("pytsk3") is None or shutil.which("mke2fs") is None,
                                 reason="pytsk3 or mke2fs missing")


def zipped(name, data):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(name, data)
    return buf.getvalue()


FILES = {"evil.txt": b"head " + MARKER + b" tail", "clean.txt": b"nothing here",
         "deep/pack.zip": zipped("inner/payload.bin", MARKER * 50)}


@pytest.fixture()
def db(tmp_path):
    d = tmp_path / "db"
    d.mkdir()
    (d / "test.ndb").write_text(NDB)
    return d


class FakeFs:
    def __init__(self, files):
        self.files = {"/" + k: v for k, v in files.items()}

    def read(self, path, offset, size):
        return self.files[path][offset:offset + size]

    def walk(self, path="/"):
        return [FileEntry(p, i, "file", len(d), True, 7) for i, (p, d) in enumerate(self.files.items())]


def test_validate_and_severity():
    with pytest.raises(ValueError):
        clamav_scan.validate({"lib": "rel/lib.so", "db": "/x"})
    with pytest.raises(ValueError):
        clamav_scan.validate({"lib": "/l", "db": "/x", "evil": 1})
    with pytest.raises(ValueError):
        clamav_scan.validate({"lib": "/l", "db": "/x", "max_size": 0})
    assert clamav_scan.validate({"lib": "/l", "db": "/x"})["max_size"] == clamav_scan.MAX_SIZE
    assert [clamav_scan.severity(s) for s in ("Win.Trojan.X", "Heuristics.Broken.Executable", "PUA.Win.Y")] == \
        ["high", "medium", "low"]


def test_missing_library_is_a_clear_error(monkeypatch, tmp_path):
    monkeypatch.setattr(clamav_lib.sys, "platform", "linux")
    monkeypatch.setenv(clamav_lib.LIB_ENV, str(tmp_path / "nope.so"))
    with pytest.raises(clamav_lib.ClamAVUnavailable, match="does not exist"):
        clamav_lib.find_library()


def test_db_files(tmp_path, db):
    with pytest.raises(ValueError, match="no ClamAV signature files"):
        clamav_lib.db_files(str(tmp_path))
    assert [p.name for p in clamav_lib.db_files(str(db))] == ["test.ndb"]


def test_worker_params_need_both_detector_and_config():
    from analizator.worker.tasks.fs import TaskParamsError, validate

    with pytest.raises(TaskParamsError):
        validate({"op": "scan", "size": 1, "detectors": ["clamav"]})
    with pytest.raises(TaskParamsError):
        validate({"op": "scan", "size": 1, "detectors": [], "clamav": {"lib": "/l", "db": "/d"}})
    assert validate({"op": "scan", "size": 1, "detectors": ["clamav"],
                     "clamav": {"lib": "/l", "db": "/d"}})["clamav"]["max_size"] > 0


@needs_clamav
def test_scan_in_process(db, tmp_path):
    errors = []
    cfg = {"lib": _lib(), "db": str(db), "max_size": 1 << 20}
    arts = list(clamav_scan.scan_clamav(FakeFs(FILES), FakeFs(FILES).walk(), cfg, errors, str(tmp_path)))
    assert {a.source_path: a.data["signature"] for a in arts} == {"/evil.txt": SIG, "/deep/pack.zip": SIG}
    assert all(a.data["severity"] == "high" and a.data["signatures"] == 1 for a in arts)
    assert errors == []
    small = {**cfg, "max_size": 20}
    assert list(clamav_scan.scan_clamav(FakeFs(FILES), FakeFs(FILES).walk(), small, errors, str(tmp_path))) == []
    assert any("exceeds 20" in e for e in errors)


@needs_clamav
def test_check_in_sandboxed_worker(db):
    from analizator.rules.clamav import check_in_worker, config

    info = check_in_worker(config(_lib(), str(db)))
    assert info["signatures"] == 1 and info["engine"] and info["databases"] == {}


@pytest.fixture()
def disk(tmp_path):
    src = tmp_path / "src"
    for rel, data in FILES.items():
        (src / rel).parent.mkdir(parents=True, exist_ok=True)
        (src / rel).write_bytes(data)
    img = tmp_path / "ext4.img"
    subprocess.run(["mke2fs", "-q", "-F", "-t", "ext4", "-d", str(src), str(img), "8M"], check=True)
    return str(img)


def _scan(disk, case, *extra):
    from analizator.cli import main

    return main(["scan", disk, "--case", case, "--no-signatures", "--no-launchd", "--no-quarantine", "--no-tcc",
                 "--no-dsstore", "--no-macho", "--json", *extra])


@needs_clamav
@needs_image
def test_cli_scan_in_sandboxed_worker(disk, db, tmp_path, capsys):
    """libclamav loads the signatures and unpacks the zip (temp files) under Landlock/seccomp/Seatbelt."""
    from analizator.casedb import CaseDB

    case = str(tmp_path / "c.noindex")
    assert _scan(disk, case, "--clamav", str(db)) == 0
    assert json.loads(capsys.readouterr().out)["artifacts"] == {"clamav": 2}
    hits = CaseDB(os.path.join(case, "case.db")).artifacts("clamav_match")
    assert sorted(h["source_path"] for h in hits) == ["/deep/pack.zip", "/evil.txt"]
    start = json.loads(open(os.path.join(case, "audit.jsonl")).readline())["event"]
    assert start["details"]["clamav"]["dir"] == str(db) and "clamav" in start["details"]["detectors"]


@needs_clamav
@needs_image
def test_cli_scan_with_installed_signatures(disk, db, tmp_path, monkeypatch, capsys):
    from analizator.rules.store import Store

    monkeypatch.setattr("analizator.rules.clamav.run_freshclam",
                        lambda staged, prev, say: shutil.copy(db / "test.ndb", staged / "test.ndb"))
    from analizator.rules.catalog import BY_NAME
    from analizator.rules.update import update_one

    entry = update_one(BY_NAME["clamav"], Store(), say=lambda m: None)
    assert entry["stats"]["signatures"] == 1 and entry["version"] == "custom"
    case = str(tmp_path / "i.noindex")
    assert _scan(disk, case, "--clamav", "installed") == 0
    assert json.loads(capsys.readouterr().out)["artifacts"] == {"clamav": 2}
    (Store().path("clamav") / "test.ndb").write_text(NDB + "# changed\n")
    assert _scan(disk, str(tmp_path / "j.noindex"), "--clamav", "installed") != 0
    assert "changed test.ndb" in capsys.readouterr().err


def test_cli_without_signatures_creates_no_case(tmp_path):
    from analizator.cli import main

    case = tmp_path / "n.noindex"
    assert main(["scan", str(tmp_path / "x.img"), "--case", str(case), "--clamav", str(tmp_path)]) != 0
    assert not case.exists()


def test_cvd_header_parsing(tmp_path):
    from analizator.worker.tasks.clamav_check import headers

    (tmp_path / "daily.cld").write_bytes(b"ClamAV-VDB:13 Dec 2026 07-12 +0000:27850:2076331:90:X:Y:raynman:1765".ljust(512))
    (tmp_path / "bogus.cvd").write_bytes(b"MZ" + bytes(600))
    assert headers(str(tmp_path)) == {"daily.cld": {"version": 27850, "signatures": 2076331,
                                                    "built": "13 Dec 2026 07-12 +0000"}}
    from analizator.rules.clamav import version

    assert version(headers(str(tmp_path))) == "daily 27850"


@needs_clamav
def test_sandbox_blocks_signatures_outside_read_list(db):
    """Proof the check above ran confined: without the db on the read list libclamav cannot open it."""
    import sys

    from analizator.rules.clamav import CHECK_LIMITS, TASK, config
    from analizator.worker.supervisor import run_worker

    if not sys.platform.startswith("linux") and sys.platform != "darwin":
        pytest.skip("POSIX sandbox only")
    cfg = config(_lib(), str(db))
    lib_only = tuple(clamav_lib.library_dirs(cfg["lib"]))
    res = run_worker(TASK, CHECK_LIMITS, lambda r: b"", params=cfg, read_dirs=lib_only)
    assert res.status == "failed" and any("cl_load" in e for e in res.errors)
