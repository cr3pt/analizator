# FILE: tests/test_imageio_dmg.py
import os
import shutil
import subprocess

import pytest
from dmg_build import build

from analizator.imageio import dmg as d
from analizator.imageio import open_image, sniff

S = 512


def _blob(n: int, seed: int) -> bytes:
    return bytes((i * 31 + seed) % 251 for i in range(n * S))


def _image(tmp_path, tables, prefix=b"") -> str:
    path = tmp_path / "x.dmg"
    path.write_bytes(build(tables, prefix))
    return str(path)


def _all_types():
    a = [(d.RAW, _blob(3, 1)), (d.ZLIB, _blob(8, 2)), (d.ZERO, bytes(2 * S)), (d.BZIP2, _blob(5, 3)),
         (d.ADC, _blob(4, 4)), (d.LZMA, _blob(2, 5)), (d.IGNORE, bytes(S))]
    b = [(d.ZLIB, _blob(4, 6))]
    return [(0, a), (40, b)]  # sectors 25..39 are not covered by any table: zeros


def _expected(tables) -> bytes:
    out = bytearray()
    for first, chunks in tables:
        out += bytes(first * S - len(out))
        for _, raw in chunks:
            out += raw
    return bytes(out)


def test_reads_every_chunk_type_across_boundaries(tmp_path):
    tables = _all_types()
    want = _expected(tables)
    path = _image(tmp_path, tables, prefix=b"\x00" * 100)
    assert sniff(path) == "dmg"
    with open_image(path) as img:
        assert isinstance(img, d.DmgImage) and img.info().size == len(want) and img.info().format == "dmg"
        assert img.read_at(0, len(want) + 999) == want
        for off, n in [(S * 3 - 7, 20), (S * 25 - 1, 3), (S * 39, S + 5), (5, 0)]:
            assert img.read_at(off, n) == want[off:off + n]


def test_adc_back_references():
    # literal "abc", then 2-byte code: length 3+1=4, distance 3 -> "abca", then 3-byte code len 4 dist 7
    src = bytes([0x82]) + b"abc" + bytes([0x04, 0x02]) + bytes([0x40, 0x00, 0x06])
    assert d.adc_decompress(src, 100) == b"abc" + b"abca" + b"abcaabc"[:4]
    with pytest.raises(d.DmgError):
        d.adc_decompress(bytes([0x04, 0x09]), 10)


def test_rejects_damaged_or_unsupported(tmp_path):
    p = tmp_path / "bad.dmg"
    p.write_bytes(build([(0, [(d.ZLIB, _blob(2, 1))])])[:-512])
    with pytest.raises(d.DmgError, match="koly"):
        d.DmgImage(str(p))
    with pytest.raises(d.DmgError):
        d.parse_mish(b"MISH" + bytes(300), 0)
    p.write_bytes(build([(0, [(d.LZFSE, _blob(1, 1))])]))
    with d.DmgImage(str(p)) as img, pytest.raises(d.DmgError, match="LZFSE"):
        img.read_at(0, 10)
    p.write_bytes(build([(0, [(d.ZLIB, bytes(4 * S))])]))  # output capped at the declared sectors
    with d.DmgImage(str(p)) as img:
        assert img.read_at(0, 4 * S) == bytes(4 * S)
    p.write_bytes(b"encrcdsa" + bytes(600))
    assert sniff(str(p)) == "encrypted-dmg"
    with pytest.raises(ValueError, match="encrypted"):
        open_image(str(p))


@pytest.mark.integration
@pytest.mark.skipif(shutil.which("dmg2img") is None, reason="dmg2img not installed")
def test_builder_matches_independent_decoder(tmp_path):
    tables = [(0, [(d.RAW, _blob(3, 1)), (d.ZLIB, _blob(8, 2)), (d.ZERO, bytes(2 * S)), (d.BZIP2, _blob(5, 3)),
                   (d.ADC, _blob(4, 4))])]
    path = _image(tmp_path, tables)
    out = tmp_path / "out.img"
    subprocess.run(["dmg2img", "-s", path, str(out)], check=True, capture_output=True)
    want = _expected(tables)
    assert out.read_bytes()[:len(want)] == want and os.path.getsize(out) >= len(want)
    with open_image(path) as img:
        assert img.read_at(0, len(want)) == want


@pytest.mark.integration
@pytest.mark.skipif(shutil.which("mke2fs") is None, reason="e2fsprogs not installed")
def test_cli_lists_ext4_inside_dmg_through_worker(tmp_path, capsys):
    pytest.importorskip("pytsk3")
    from analizator.cli import main

    (tmp_path / "tree/docs").mkdir(parents=True)
    (tmp_path / "tree/docs/a.txt").write_text("hello")
    raw = tmp_path / "fs.img"
    subprocess.run(["mke2fs", "-q", "-t", "ext4", "-F", "-d", str(tmp_path / "tree"), str(raw), "4M"],
                   check=True, capture_output=True)
    data = raw.read_bytes()
    step = 64 * S
    chunks = [(d.ZLIB if i % 2 else d.BZIP2, data[i * step:(i + 1) * step]) for i in range(len(data) // step)]
    path = _image(tmp_path, [(0, chunks)])
    assert main(["ls", path, "-r"]) == 0
    assert "/docs/a.txt" in capsys.readouterr().out


def test_lzfse_chunks_with_size_check(tmp_path, monkeypatch):
    lz = pytest.importorskip("liblzfse")
    import dmg_build

    monkeypatch.setitem(dmg_build._COMPRESS, d.LZFSE, lz.compress)
    raw = _blob(16, 9) + bytes(16 * S)
    path = _image(tmp_path, [(0, [(d.LZFSE, raw)])])
    with open_image(path) as img:
        assert img.read_at(0, len(raw)) == raw
    comp = lz.compress(raw)
    assert d.lzfse_raw_size(comp) == len(raw)
    with pytest.raises(d.DmgError, match="does not match"):
        d._lzfse(comp, len(raw) - S)
    with pytest.raises(d.DmgError):
        d.lzfse_raw_size(comp[:20])


def test_lzfse_zero_header_size_is_rejected_not_a_hang():
    import struct

    block = b"bvx2" + struct.pack("<I", 4096) + bytes(24)  # header_size field (v2 low 32 bits) = 0
    with pytest.raises(d.DmgError, match="header size"):
        d.lzfse_raw_size(block + b"bvx$")


def test_truncated_raw_chunk_is_an_error():
    with pytest.raises(d.DmgError, match="truncated raw"):
        d._decode(d.RAW, b"\0" * 100, 512)
