# FILE: tests/test_imageio_vhdx.py
"""VHDX (T-008h): header choice by sequence number and CRC-32C, refused logs and parents."""
import gzip
import hashlib
import struct
from pathlib import Path

import pytest

from analizator.hashing import hash_image
from analizator.imageio import open_image, sniff
from analizator.imageio.vhdx import FILE_PARAMS, KIB, VhdxError, VhdxImage, crc32c

SAMPLE = Path(__file__).parent / "data" / "ext2.vhdx.gz"
RAW_SHA256 = "a6c2f0e39afe6c6ab432ca5465349fcefe8dc944398e97b2d957d3f89dbb5d80"  # qemu-img convert -O raw


@pytest.fixture
def vhdx(tmp_path):
    p = tmp_path / "d.vhdx"
    p.write_bytes(gzip.decompress(SAMPLE.read_bytes()))
    return p


def rewrite_header(p: Path, off: int, patch) -> None:
    d = bytearray(p.read_bytes())
    h = bytearray(d[off:off + 4 * KIB])
    patch(h)
    h[4:8] = bytes(4)
    h[4:8] = struct.pack("<I", crc32c(bytes(h)))
    d[off:off + 4 * KIB] = h
    p.write_bytes(bytes(d))


def test_crc32c_known_value():
    assert crc32c(b"123456789") == 0xE3069283


def test_reads_like_qemu(vhdx):
    assert sniff(str(vhdx)) == "vhdx"
    with open_image(str(vhdx)) as img:
        assert img.info().size == 4 << 20
        assert hashlib.sha256(img.read_at(0, 4 << 20)).hexdigest() == RAW_SHA256


def test_one_corrupt_header_falls_back(vhdx):
    d = bytearray(vhdx.read_bytes())
    d[64 * KIB + 100] ^= 0xFF
    vhdx.write_bytes(bytes(d))
    with VhdxImage(str(vhdx)) as img:
        assert img.info().size == 4 << 20


def test_both_headers_corrupt(vhdx):
    d = bytearray(vhdx.read_bytes())
    d[64 * KIB + 100] ^= 0xFF
    d[128 * KIB + 100] ^= 0xFF
    vhdx.write_bytes(bytes(d))
    with pytest.raises(VhdxError, match="no valid VHDX header"):
        VhdxImage(str(vhdx))


def test_pending_log_refused(vhdx):
    def set_log(h):
        h[48:64] = b"L" * 16
        h[8:16] = struct.pack("<Q", 2**40)  # newest header wins
    rewrite_header(vhdx, 128 * KIB, set_log)
    with pytest.raises(VhdxError, match="log not empty"):
        VhdxImage(str(vhdx))


def test_parent_refused(vhdx):
    d = bytearray(vhdx.read_bytes())
    i = d.find(FILE_PARAMS.bytes_le)
    meta = d.rfind(b"metadata", 0, i)
    off, = struct.unpack_from("<I", d, i + 16)
    d[meta + off + 4] |= 2
    vhdx.write_bytes(bytes(d))
    with pytest.raises(VhdxError, match="differencing"):
        VhdxImage(str(vhdx))


def test_crc32c_word_boundaries():
    # Independent bitwise Castagnoli reference for full words and all tail lengths.
    data = bytes(range(256)) + b"\xff\x80\x01"
    crc = 0xFFFFFFFF
    assert crc32c(b"") == 0
    for length, byte in enumerate(data, 1):
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
        assert crc32c(data[:length]) == crc ^ 0xFFFFFFFF


@pytest.mark.parametrize("available", [0, 128])
def test_truncated_present_block(vhdx, available):
    with VhdxImage(str(vhdx)) as img:
        entry = img._bat[0]
        assert entry & 7 == 6
        start = (entry >> 20) << 20
    with vhdx.open("r+b") as f:
        f.truncate(start + available)
    with VhdxImage(str(vhdx)) as img:
        assert img.read_at(1 << 20, 512) == bytes(512)
        with pytest.raises(VhdxError, match="short"):
            img.read_at(0, 512)
        with pytest.raises(VhdxError, match="short"):
            hash_image(img)
