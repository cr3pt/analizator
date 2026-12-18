# FILE: tests/test_export.py
"""T-064: export of allocated files and the CSV hash list."""
import csv
import gzip
import hashlib
import importlib.util
import json
import os
import shutil
import stat
import subprocess

import pytest

from analizator.contracts.types import FileEntry
from analizator.export_names import KeepNames, clean_component
from analizator.recover import CHUNK, RecoveryWriter, export_messages

needs_tsk = pytest.mark.skipif(importlib.util.find_spec("pytsk3") is None, reason="pytsk3 not installed")


@pytest.mark.parametrize("raw, clean", [
    ("..", "_"), (".", "_"), ("", "_"), ("a/b", "a_b"), ("a\\b", "a_b"), ("x\ny", "x_y"),
    ("evil‮gnp.exe", "evil_gnp.exe"), ("CON", "_CON"), ("lpt1.txt", "_lpt1.txt"),
    ("name. ", "name"), ("a:b*?", "a_b__"), ("zażółć.txt", "zażółć.txt"),
])
def test_clean_component(raw, clean):
    assert clean_component(raw) == clean


def test_clean_component_length_is_bounded_in_bytes():
    out = clean_component("ż" * 200)
    assert len(out.encode()) <= 120 and out == "ż" * 60


def test_keep_names_unique_case_insensitive_and_confined():
    n = KeepNames()
    got = [n(i, p) for i, p in enumerate(["/A.txt", "/a.txt", "/d/x", "/D/x", "/../../etc/passwd", "/a.txt"])]
    assert got[0] == "files/A.txt" and got[1] == "files/a~2.txt" and got[5] == "files/a~3.txt"
    assert got[2] == "files/d/x" and got[3] == "files/D~2/x"
    assert got[4] == "files/_/_/etc/passwd"
    assert all(os.path.normpath(g).startswith("files/") for g in got)


class Fs:
    def __init__(self, files):
        self.files = files

    def read(self, path, off, size):
        return self.files[path][off:off + size]


def test_export_messages_reads_allocated_files_by_path():
    big = os.urandom(CHUNK + 5)
    fs = Fs({"/big": big, "/empty": b""})
    entries = [FileEntry("/big", 3, "file", len(big)), FileEntry("/empty", 4, "file", 0),
               FileEntry("/gone", 5, "file", 9, False), FileEntry("/d", 6, "dir", 0),
               FileEntry("/huge", 7, "file", 1 << 40)]
    errors: list[str] = []
    out = list(export_messages(fs, entries, 1 << 30, errors))
    assert errors == [] and [m.source_path for m in out if m.data["last"]] == ["/big", "/empty", "/huge"]
    assert out[-1].data["error"] == f"larger than {1 << 30} bytes"


def test_writer_keeps_empty_files_and_uses_namer(tmp_path):
    w = RecoveryWriter(str(tmp_path / "o"), 10, 10, KeepNames(), keep_empty=True)
    from tests.test_recover import msg

    rec = w.feed(msg(1, "/dir/e.txt", 0, last=True, size=0))
    p = tmp_path / "o" / "files" / "dir" / "e.txt"
    assert rec["file"] == "files/dir/e.txt" and p.exists() and stat.S_IMODE(p.stat().st_mode) == 0o400


def _ext4(tmp_path):
    if not shutil.which("mkfs.ext4"):
        pytest.skip("mkfs.ext4 missing")
    src = tmp_path / "src"
    (src / "docs" / "sub").mkdir(parents=True)
    files = {"docs/a.txt": b"alpha\n", "docs/A.TXT": b"upper", "docs/sub/big.bin": os.urandom(700_000),
             "docs/CON": b"reserved", "docs/evil‮gnp.exe": b"MZ", "docs/empty": b"", "top.txt": b"t"}
    for rel, data in files.items():
        (src / rel).write_bytes(data)
    img = str(tmp_path / "ext4.img")
    subprocess.run(["mkfs.ext4", "-q", "-d", str(src), img, "8M"], check=True, capture_output=True)
    return img, files


@pytest.mark.integration
@needs_tsk
def test_export_cli_keep_names_through_worker(tmp_path, capsys):
    from analizator.audit import verify
    from analizator.casedb import CaseDB
    from analizator.cli import main

    img, files = _ext4(tmp_path)
    before = hashlib.sha256(open(img, "rb").read()).hexdigest()
    case = str(tmp_path / "case.noindex")
    assert main(["export", img, "--case", case, "--path", "/docs", "-r", "--keep-names", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    got = {r["path"]: r for r in out["files"]}
    want = {f"/{k}": v for k, v in files.items() if k.startswith("docs/")}
    assert set(got) == set(want)
    for path, data in want.items():
        r = got[path]
        disk = os.path.join(case, out["out"], r["file"])
        assert open(disk, "rb").read() == data and r["sha256"] == hashlib.sha256(data).hexdigest()
        assert stat.S_IMODE(os.stat(disk).st_mode) == 0o400
        assert os.path.realpath(disk).startswith(os.path.realpath(os.path.join(case, out["out"], "files")))
    assert got["/docs/CON"]["file"] == "files/docs/_CON"
    assert got["/docs/evil‮gnp.exe"]["file"] == "files/docs/evil_gnp.exe"
    pair = {got["/docs/a.txt"]["file"], got["/docs/A.TXT"]["file"]}  # walk order decides who gets ~2
    assert pair in ({"files/docs/a.txt", "files/docs/A~2.TXT"}, {"files/docs/A.TXT", "files/docs/a~2.txt"})
    events = [json.loads(x)["event"]["action"] for x in open(os.path.join(case, "audit.jsonl"))]
    assert events == ["export_start", "export_done"] and verify(f"{case}/audit.jsonl").ok
    assert len(CaseDB(os.path.join(case, "case.db")).artifacts("exported_file")) == len(want)
    assert main(["export", img, "--case", case, "--path", "/top.txt"]) == 0
    assert "exported=1" in capsys.readouterr().out
    assert hashlib.sha256(open(img, "rb").read()).hexdigest() == before


@pytest.mark.integration
@needs_tsk
def test_hashlist_csv_matches_files(noindex_dir, capsys):
    from analizator.cli import main

    img, files = _ext4(noindex_dir)
    out = str(noindex_dir / "h.csv")
    case = str(noindex_dir / "case.noindex")
    assert main(["hashlist", img, "--out", out, "--case", case]) == 0
    rows = list(csv.reader(open(out, newline="", encoding="utf-8")))
    assert rows[0] == ["md5", "sha1", "sha256", "size", "mtime_utc", "path"]
    by_path = {r[5]: r for r in rows[1:]}
    for rel, data in files.items():
        if data:  # empty files have no digest, like the NSRL lookup
            r = by_path[f"/{rel}"]
            assert r[:4] == [hashlib.md5(data).hexdigest(), hashlib.sha1(data).hexdigest(),
                             hashlib.sha256(data).hexdigest(), str(len(data))]
    assert stat.S_IMODE(os.stat(out).st_mode) == 0o400
    mtime = os.stat(out).st_mtime_ns
    assert main(["hashlist", img, "--out", out]) != 0 and os.stat(out).st_mtime_ns == mtime
    sub = str(noindex_dir / "sub.csv")
    assert main(["hashlist", img, "--out", sub, "--path", "/docs/sub"]) == 0
    assert [r[5] for r in list(csv.reader(open(sub, encoding="utf-8")))[1:]] == ["/docs/sub/big.bin"]


@pytest.mark.integration
@needs_tsk
def test_export_apfs_matches_hashlist(noindex_dir, capsys):
    if importlib.util.find_spec("pyfsapfs") is None:
        pytest.skip("libfsapfs-python not installed")
    from analizator.cli import main

    img = str(noindex_dir / "apfs.raw")
    with gzip.open(os.path.join(os.path.dirname(__file__), "data", "apfs.raw.gz")) as src, open(img, "wb") as dst:
        shutil.copyfileobj(src, dst)
    case = str(noindex_dir / "case.noindex")
    assert main(["export", img, "--case", case, "-r", "--json"]) == 0
    exported = {r["path"]: r["sha256"] for r in json.loads(capsys.readouterr().out)["files"] if r["size"]}
    out = str(noindex_dir / "h.csv")
    assert main(["hashlist", img, "--out", out]) == 0
    listed = {r[5]: r[2] for r in list(csv.reader(open(out, encoding="utf-8")))[1:]}
    assert exported and exported == listed


def test_keep_names_treats_nfc_and_nfd_spellings_as_one_name():
    names = KeepNames()
    first, second = names(1, "/a/caf\u00e9.txt"), names(2, "/a/cafe\u0301.txt")
    assert first == "files/a/caf\u00e9.txt" and second.endswith("~2.txt")


def test_hashlist_csv_quotes_formula_cells(tmp_path):
    from analizator.commands_export import write_csv

    out = tmp_path / "h.csv"
    write_csv(str(out), [("=1+1", "a", "b", "1", "t", "/ok"), ("x", "y", "z", "1", "t", "@SUM(A1)")])
    rows = list(csv.reader(out.read_text(encoding="utf-8").splitlines()))
    assert rows[1][0] == "'=1+1" and rows[1][5] == "/ok" and rows[2][5] == "'@SUM(A1)"
