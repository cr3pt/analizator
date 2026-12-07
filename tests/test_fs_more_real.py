# FILE: tests/test_fs_more_real.py
"""T-011w: FAT, NTFS, exFAT and HFS+ through pytsk3 on images built by the OS tools (no mounting).

FAT: mkfs.vfat + mtools (files, a directory, a deleted file, preserved mtime).
NTFS: mkntfs + ntfscp (incl. alternate data streams). exFAT/HFS+: empty file systems from mkfs.exfat / mkfs.hfsplus (populating
them needs a kernel mount, which the test container does not have).
"""
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess

import pytest

pytestmark = pytest.mark.integration
needs_tsk = pytest.mark.skipif(importlib.util.find_spec("pytsk3") is None, reason="pytsk3 not installed")
BIG = os.urandom(200_000)
MTIME = 1_700_000_000


def need(*tools):
    missing = [t for t in tools if not shutil.which(t)]
    if missing:
        pytest.skip(f"missing tools: {missing}")


def sh(*cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, env={**os.environ, "TZ": "UTC"}, **kw)


@pytest.fixture(scope="module")
def src(tmp_path_factory):
    d = tmp_path_factory.mktemp("src")
    (d / "a.txt").write_bytes(b"hello fs")
    (d / "big.bin").write_bytes(BIG)
    (d / "fake.pdf").write_bytes(b"MZ" + bytes(58) + (0x80).to_bytes(4, "little") + bytes(200))
    for f in d.iterdir():
        os.utime(f, (MTIME, MTIME))
    return d


def open_fs(img):
    from analizator.contracts.types import Partition
    from analizator.fs import TskVolume
    from analizator.imageio import RawImage

    raw = RawImage(str(img))
    return raw, TskVolume(raw, Partition(1, 0, raw.info().size, "t", "")).open_filesystem()


def user_entries(fs):
    return {e.path: e for e in fs.walk() if not e.path.startswith("/$") and "Volume Label" not in e.path}


@needs_tsk
def test_fat_against_mtools(src, tmp_path):
    need("mkfs.vfat", "mcopy", "mmd", "mdel", "mdir")
    img = str(tmp_path / "fat.img")
    sh("truncate", "-s", "8M", img)
    sh("mkfs.vfat", "-n", "EVID", img)
    sh("mmd", "-i", img, "::/docs")
    sh("mcopy", "-m", "-i", img, str(src / "a.txt"), "::/docs/a.txt")
    for name in ("big.bin", "fake.pdf"):
        sh("mcopy", "-m", "-i", img, str(src / name), f"::/{name}")
    sh("mcopy", "-i", img, str(src / "a.txt"), "::/gone.txt")
    sh("mdel", "-i", img, "::/gone.txt")
    lfn = "Raport końcowy – śledztwo 2026.docx"  # VFAT long name, UTF-16 in LFN entries
    sh("mcopy", "-i", img, str(src / "a.txt"), f"::/docs/{lfn}")
    assert "a        txt         8 2023-11-14  22:13" in sh("mdir", "-i", img, "::/docs").stdout
    raw, fs = open_fs(img)
    try:
        es = user_entries(fs)
        assert fs.fs_type.startswith("fat") and es["/docs"].kind == "dir"
        assert es["/docs/a.txt"].size == 8 and es["/docs/a.txt"].mtime_ns == MTIME * 10**9
        assert fs.read(f"/docs/{lfn}", 0, 100) == b"hello fs"
        assert hashlib.sha256(fs.read("/big.bin", 0, len(BIG))).digest() == hashlib.sha256(BIG).digest()
        deleted = [e for p, e in es.items() if p.endswith("one.txt")]
        assert len(deleted) == 1 and not deleted[0].allocated  # FAT overwrites the first name byte
    finally:
        raw.close()


@needs_tsk
def test_ntfs_against_ntfsls_and_worker_scan(src, tmp_path, capsys):
    need("mkntfs", "ntfscp", "ntfsls")
    from analizator.casedb import CaseDB
    from analizator.cli import main

    img = str(tmp_path / "ntfs.img")
    sh("truncate", "-s", "16M", img)
    sh("mkntfs", "-q", "-F", "-f", img)
    for name in ("a.txt", "big.bin", "fake.pdf"):
        sh("ntfscp", "-f", img, str(src / name), name)
    zone = tmp_path / "zone"
    zone.write_bytes(b"[ZoneTransfer]\r\nZoneId=3\r\n")
    sh("ntfscp", "-f", "-N", "Zone.Identifier", img, str(zone), "a.txt")
    sh("ntfscp", "-f", "-N", "evil.pdf", img, str(src / "fake.pdf"), "a.txt")  # PE hidden in an ADS
    listed = set(sh("ntfsls", "-f", img).stdout.split())
    raw, fs = open_fs(img)
    try:
        es = user_entries(fs)
        assert fs.fs_type == "ntfs" and {p.lstrip("/") for p in es} >= listed >= {"a.txt", "big.bin", "fake.pdf"}
        assert fs.read("/a.txt", 0, 100) == b"hello fs" and es["/big.bin"].size == len(BIG)
        assert fs.read("/big.bin", 100_000, 16) == BIG[100_000:100_016]
        assert es["/a.txt:Zone.Identifier"].size == len(zone.read_bytes()) and fs.read("/a.txt", 0, 100) == b"hello fs"
        assert fs.read("/a.txt:Zone.Identifier", 0, 100) == zone.read_bytes()
        assert fs.stat("/a.txt:evil.pdf").size == (src / "fake.pdf").stat().st_size
        with pytest.raises(FileNotFoundError):
            fs.read("/a.txt:missing", 0, 1)
    finally:
        raw.close()
    case = str(tmp_path / "n.noindex")
    assert main(["scan", img, "--case", case, "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["fs_type"] == "ntfs" and out["artifacts"].get("signatures") == 2
    hits = CaseDB(os.path.join(case, "case.db")).artifacts("extension_mismatch")
    assert {h["source_path"] for h in hits} == {"/fake.pdf", "/a.txt:evil.pdf"}
    assert {h["data"]["detected"] for h in hits} == {"pe"}


@needs_tsk
@pytest.mark.parametrize("tool,args,fs_prefix", [("mkfs.exfat", (), "exfat"), ("mkfs.hfsplus", ("-v", "EVID"), "hfs")])
def test_empty_exfat_and_hfsplus_open(tmp_path, tool, args, fs_prefix):
    need(tool)
    img = str(tmp_path / "e.img")
    sh("truncate", "-s", "16M", img)
    sh(tool, *args, img)
    raw, fs = open_fs(img)
    try:
        assert str(fs.fs_type).startswith(fs_prefix)
        assert [p for p in user_entries(fs) if not p.startswith("/.")] == []
    finally:
        raw.close()
