# FILE: tests/test_udf_iso.py
"""T-069: UDF and ISO 9660 (Joliet, Rock Ridge) as evidence, own parsers."""
import hashlib
import json
import os
import random
import shutil
import struct
import subprocess

import pytest

from analizator.fs.iso9660 import Iso9660FileSystem, IsoError, is_iso9660
from analizator.fs.udf import UdfFileSystem, is_udf
from analizator.fs.udf_desc import UdfError, dstring, timestamp_ns
from tests import udf_build


class Mem:
    def __init__(self, data):
        self.data = data

    def read_at(self, off, n):
        return self.data[off:off + n]


@pytest.mark.parametrize("meta", [False, True], ids=["udf-2.01", "udf-2.50-metadata"])
def test_udf_tree_times_and_data(meta):
    img, files = udf_build.sample(meta)
    fs = UdfFileSystem(Mem(img), 0, len(img))
    assert is_udf(Mem(img), len(img)) and fs.vol.name == "UDFTEST"
    entries = {e.path: e for e in fs.walk()}
    assert set(entries) == {*files, "/dir", "/dir/sub", "/deleted.txt"}
    for path, data in files.items():
        assert fs.read(path, 0, 1 << 20) == data and entries[path].size == len(data)
        assert entries[path].mtime_ns == udf_build.TS_NS
    big = files["/dir/sub/big.bin"]
    assert fs.read("/dir/sub/big.bin", 4990, 20) == big[4990:5010]  # across the sparse hole
    assert not entries["/deleted.txt"].allocated and fs.read("/deleted.txt", 0, 99) == b"gone but readable"
    assert entries["/Zażółć.txt"].btime_ns == udf_build.TS_NS  # EFE creation time
    assert fs.stat("/dir").kind == "dir" and [e.path for e in fs.walk("/dir")] == ["/dir/sub", "/dir/sub/big.bin"]
    with pytest.raises(FileNotFoundError):
        fs.stat("/nope")
    assert fs.errors == []


def test_udf_helpers():
    assert dstring(b"\x10\x00a\x01\x42") == "ał" and dstring(b"\x08abc") == "abc"
    with pytest.raises(UdfError):
        dstring(b"\x07x")
    plus2h = struct.pack("<HhBBBBBBBB", (1 << 12) | 120, 2024, 1, 1, 12, 0, 0, 0, 0, 0)
    assert timestamp_ns(plus2h) == 1704110400 * 10**9 - 2 * 3600 * 10**9
    assert timestamp_ns(bytes(12)) is None


def test_udf_fuzz_only_raises_parse_errors():
    img, _ = udf_build.sample(True)
    rng = random.Random(7)
    for _ in range(300):
        bad = bytearray(img)
        for _ in range(rng.randint(1, 40)):
            base = rng.choice((256, 32, 33, rng.randrange(300, len(bad) // 2048))) * 2048
            bad[base + rng.randrange(2048)] = rng.randrange(256)
        try:
            fs = UdfFileSystem(Mem(bytes(bad)), 0, len(bad))
            for e in fs.walk():
                if e.kind == "file":
                    fs.read(e.path, 0, 1 << 16)
        except (UdfError, FileNotFoundError, struct.error, UnicodeDecodeError):
            pass


def _tool(name):
    if not shutil.which(name):
        pytest.skip(f"{name} missing")


@pytest.fixture
def tree(tmp_path):
    src = tmp_path / "src"
    deep = src / "deep" / "a" / "b" / "c" / "d" / "e" / "f" / "g" / "h" / "i"
    deep.mkdir(parents=True)
    files = {"a.txt": b"alpha\n", "Zażółć gęślą.txt": "jaźń".encode(), "big.bin": os.urandom(300_000),
             "deep/a/b/c/d/e/f/g/h/i/x.txt": b"deep\n"}
    for rel, data in files.items():
        (src / rel).write_bytes(data)
    os.symlink("a.txt", src / "link")
    return src, files


def _open(path):
    with open(path, "rb") as fh:
        data = fh.read()
    return Iso9660FileSystem(Mem(data), 0, len(data)), data


@pytest.mark.parametrize("args, deep", [(["-R"], True), (["-J", "-joliet-long"], False)], ids=["rockridge", "joliet"])
def test_iso9660_xorriso(tmp_path, tree, args, deep):
    _tool("xorriso")
    src, files = tree
    iso = tmp_path / "t.iso"
    subprocess.run(["xorriso", "-as", "mkisofs", "-quiet", *args, "-o", str(iso), str(src)],
                   check=True, capture_output=True)
    fs, data = _open(iso)
    assert is_iso9660(Mem(data), len(data))
    paths = {e.path: e for e in fs.walk()}
    for rel, content in files.items():
        if deep or not rel.startswith("deep"):
            assert fs.read(f"/{rel}", 0, 1 << 20) == content
            assert paths[f"/{rel}"].mtime_ns is not None
    if fs.rock_ridge:
        assert paths["/link"].kind == "symlink" and fs.read("/link", 0, 99) == b"a.txt"
    assert fs.errors == []


def test_iso9660_rock_ridge_relocated_dirs(tmp_path, tree):
    _tool("genisoimage")
    src, files = tree
    iso = tmp_path / "g.iso"
    subprocess.run(["genisoimage", "-quiet", "-R", "-o", str(iso), str(src)], check=True, capture_output=True)
    fs, _ = _open(iso)
    deep = "/deep/a/b/c/d/e/f/g/h/i/x.txt"
    assert deep in {e.path for e in fs.walk()} and fs.read(deep, 0, 99) == files[deep[1:]]


def test_iso9660_fuzz_only_raises_parse_errors(tmp_path, tree):
    _tool("xorriso")
    src, _ = tree
    iso = tmp_path / "t.iso"
    subprocess.run(["xorriso", "-as", "mkisofs", "-quiet", "-R", "-J", "-o", str(iso), str(src)],
                   check=True, capture_output=True)
    img = iso.read_bytes()
    rng = random.Random(9)
    for _ in range(300):
        bad = bytearray(img)
        for _ in range(rng.randint(1, 30)):
            base = rng.choice((16, 17, rng.randrange(18, 60))) * 2048
            bad[base + rng.randrange(2048)] = rng.randrange(256)
        try:
            fs = Iso9660FileSystem(Mem(bytes(bad)), 0, len(bad))
            for e in fs.walk():
                if e.kind == "file":
                    fs.read(e.path, 0, 1 << 16)
        except (IsoError, FileNotFoundError, struct.error):
            pass


def test_udf_aed_loop_is_refused():
    b = udf_build.Builder(False)
    part, loc = b.desc(lambda at: udf_build.tag(258, at, struct.pack("<II", 0, 16)
                                                + udf_build.long_ad(udf_build.BS, at, 0, kind=3)))
    first = udf_build.long_ad(udf_build.BS, loc, part, kind=3)
    fpart, floc = b.desc(lambda at: udf_build.entry(5, 10, first, 1, at))
    root = b.directory([(udf_build.d8("x"), udf_build.long_ad(udf_build.BS, floc, fpart), 0)])
    img = b.image(root)
    fs = UdfFileSystem(Mem(img), 0, len(img))
    with pytest.raises(UdfError, match="loop"):
        fs.read("/x", 0, 10)


def test_iso9660_rejects_garbage():
    with pytest.raises(IsoError):
        Iso9660FileSystem(Mem(bytes(16 * 2048) + b"\x01CD001" + bytes(2041)), 0, 17 * 2048)


@pytest.mark.integration
def test_cli_ls_export_through_worker(tmp_path, tree, capsys):
    from analizator.cli import main

    img, files = udf_build.sample(True)
    path = tmp_path / "disc.udf"
    path.write_bytes(img)
    assert main(["ls", str(path), "-r"]) == 0
    assert "/dir/sub/big.bin" in capsys.readouterr().out
    case = str(tmp_path / "case.noindex")
    assert main(["export", str(path), "--case", case, "-r", "--json"]) == 0
    out = {r["path"]: r["sha256"] for r in json.loads(capsys.readouterr().out)["files"]}
    assert all(out[p] == hashlib.sha256(d).hexdigest() for p, d in files.items())
    if shutil.which("xorriso"):
        src, tfiles = tree
        iso = tmp_path / "t.iso"
        subprocess.run(["xorriso", "-as", "mkisofs", "-quiet", "-R", "-J", "-o", str(iso), str(src)],
                       check=True, capture_output=True)
        assert main(["ls", str(iso), "--path", "/", "--json"]) == 0
        names = [json.loads(line)["path"] for line in capsys.readouterr().out.splitlines()]
        assert "/Zażółć gęślą.txt" in names
