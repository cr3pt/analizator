# FILE: tests/test_convert.py
"""T-065: `convert` any evidence to RAW/E01, one partition, decrypted BitLocker."""
import gzip
import hashlib
import importlib.util
import json
import os
import shutil
import stat
import struct

import pytest

from analizator.cli import main

DATA = os.path.join(os.path.dirname(__file__), "data")
needs_ewf = pytest.mark.skipif(importlib.util.find_spec("pyewf") is None, reason="libewf-python not installed")


def _sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def _gunzip(name, tmp_path):
    out = tmp_path / name[:-3]
    with gzip.open(os.path.join(DATA, name)) as src, open(out, "wb") as dst:
        shutil.copyfileobj(src, dst)
    return str(out)


def _hash(image, capsys):
    assert main(["hash", image, "--json"]) == 0
    return json.loads(capsys.readouterr().out)["sha256"]


@pytest.mark.integration
@needs_ewf
def test_e01_to_raw_to_e01_round_trip(noindex_dir, capsys):
    src = os.path.join(DATA, "ext2.E01")
    before = _sha(src)
    case = str(noindex_dir / "case.noindex")
    raw = str(noindex_dir / "x.dd")
    assert main(["convert", src, "--out", raw, "--case", case, "--json"]) == 0
    info = json.loads(capsys.readouterr().out)
    assert info["verified"] is True and info["source_stored_md5_match"] is True
    assert info["digests"]["sha256"] == _sha(raw) == _hash(src, capsys)
    assert stat.S_IMODE(os.stat(raw).st_mode) == (0o444 if os.name == "nt" else 0o400)
    assert os.path.exists(raw + ".json")
    e01 = str(noindex_dir / "y.E01")
    assert main(["convert", raw, "--out", e01, "--case", case, "--description", "copy"]) == 0
    capsys.readouterr()
    assert _hash(e01, capsys) == _sha(raw)
    if shutil.which("ewfverify"):
        import subprocess

        subprocess.run(["ewfverify", "-q", e01], check=True, capture_output=True)
    actions = [json.loads(x)["event"]["action"] for x in open(os.path.join(case, "audit.jsonl"))]
    assert actions == ["convert_start", "convert_done", "convert_start", "convert_done"]
    assert main(["convert", src, "--out", raw]) != 0  # never overwrites
    assert _sha(src) == before


@pytest.mark.integration
@pytest.mark.parametrize("name", ["ext2.qcow2.gz", "ext2.vhdx.gz", "ext2.vmdk.gz"])
def test_containers_decoded_in_worker(noindex_dir, capsys, name):
    src = _gunzip(name, noindex_dir)
    out = str(noindex_dir / "o.dd")
    assert main(["convert", src, "--out", out]) == 0
    capsys.readouterr()
    assert _sha(out) == _hash(src, capsys)


@pytest.mark.integration
def test_one_partition(noindex_dir, capsys):
    data = bytearray(64 * 512)
    data[446 + 4] = 0x83
    struct.pack_into("<II", data, 446 + 8, 8, 16)
    data[510:512] = b"\x55\xaa"
    data[8 * 512:24 * 512] = os.urandom(16 * 512)
    img = noindex_dir / "mbr.dd"
    img.write_bytes(bytes(data))
    out = str(noindex_dir / "p.dd")
    assert main(["convert", str(img), "--partition", "1", "--out", out]) == 0
    assert open(out, "rb").read() == bytes(data[8 * 512:24 * 512])


@pytest.mark.integration
def test_bitlocker_partition_written_decrypted(noindex_dir, capsys, monkeypatch):
    pytest.importorskip("cryptography")
    from tests.bitlocker_build import build
    from tests.test_bitlocker import RK

    plain = os.urandom(200 * 1024)
    vol = build(plain, {"recovery": RK})
    img = noindex_dir / "bl.raw"
    img.write_bytes(vol.image)
    enc = str(noindex_dir / "enc.dd")
    assert main(["convert", str(img), "--out", enc]) == 0  # no secret: the encrypted bytes as they are
    assert open(enc, "rb").read() == vol.image
    monkeypatch.setenv("RK", RK)
    dec = str(noindex_dir / "dec.dd")
    assert main(["convert", str(img), "--partition", "0", "--recovery-key-env", "RK", "--out", dec]) != 0
    case = str(noindex_dir / "case.noindex")
    capsys.readouterr()
    assert main(["convert", str(img), "--partition", "0", "--recovery-key-env", "RK", "--legal-basis", "test",
                 "--out", dec, "--case", case, "--json"]) == 0
    info = json.loads(capsys.readouterr().out)
    assert info["decrypted"] is True and open(dec, "rb").read()[:len(plain)] == plain
    start = json.loads(open(os.path.join(case, "audit.jsonl")).readline())["event"]
    assert start["details"]["unlock"]["legal_basis"] == "test"


def test_single_raw_conversion_labels_logical_digest(noindex_dir, capsys):
    source, output, case = (noindex_dir / name for name in ("source.dd", "result.dd", "case.noindex"))
    source.write_bytes(bytes(range(256)) * 8)
    assert main(["convert", str(source), "--out", str(output), "--case", str(case), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["digest_scope"] == "logical_media" and data["verified"] is True
    assert data["digests"]["sha256"] == _sha(source) == _sha(output)
    event = json.loads((case / "audit.jsonl").read_text().splitlines()[-1])["event"]
    assert event["details"]["digest_scope"] == "logical_media"
