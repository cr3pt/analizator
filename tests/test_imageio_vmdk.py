# FILE: tests/test_imageio_vmdk.py
"""Synthetic VMDK sparse extents: holes, zeroed grains, compressed grains and hostile headers (T-008f)."""
import struct
import zlib

import pytest

from analizator.imageio import open_image, sniff
from analizator.imageio.vmdk import VmdkError, VmdkImage

GRAIN = 8  # sectors


def header(capacity=32, grain=GRAIN, gtes=4, gd=1, flags=0, version=1):
    h = struct.pack("<4sIIQQQQIQQQ", b"KDMV", version, flags, capacity, grain, 0, 0, gtes, 0, gd, 0)
    return h + bytes(512 - len(h))


def build(path, table: list[int], grains: dict[int, bytes], flags=0, **kw):
    """GD at sector 1 -> one GT at sector 2; grain payloads at the given sectors."""
    data = bytearray(header(flags=flags, **kw) + struct.pack("<I", 2).ljust(512, b"\0")
                     + struct.pack(f"<{len(table)}I", *table).ljust(512, b"\0"))
    for sec, payload in sorted(grains.items()):
        data += bytes(sec * 512 - len(data)) + payload
    data += bytes(-len(data) % 512)
    path.write_bytes(bytes(data))
    return str(path)


def test_holes_zeroed_and_data(tmp_path):
    p = build(tmp_path / "a.vmdk", [0, 1, 3, 0], {3: b"D" * 4096})
    assert sniff(p) == "vmdk"
    with open_image(p) as img:
        assert img.info().size == 32 * 512
        assert img.read_at(0, 8192) == bytes(8192)
        assert img.read_at(8190, 4) == b"\0\0DD"
        assert img.read_at(16380, 100) == b"\0" * 4


def test_compressed_grain_is_capped(tmp_path):
    bomb = zlib.compress(b"Z" * (1 << 20))
    marker = struct.pack("<QI", 0, len(bomb)) + bomb
    p = build(tmp_path / "c.vmdk", [3, 0, 0, 0], {3: marker}, flags=1 << 16)
    with VmdkImage(p) as img:
        assert img.read_at(0, 8192) == b"Z" * 4096 + bytes(4096)


def test_corrupt_compressed_grain(tmp_path):
    p = build(tmp_path / "x.vmdk", [3, 0, 0, 0], {3: struct.pack("<QI", 0, 8) + b"notzlib!"}, flags=1 << 16)
    with VmdkImage(p) as img, pytest.raises(VmdkError, match="corrupt"):
        img.read_at(0, 10)


@pytest.mark.parametrize("kw,msg", [
    ({"grain": 3}, "grain size"),
    ({"gtes": 0}, "grain size"),
    ({"version": 9}, "version"),
    ({"gd": 999}, "grain directory"),
    ({"capacity": 1 << 50, "grain": 1, "gtes": 1}, "grain directory"),
])
def test_hostile_headers(tmp_path, kw, msg):
    with pytest.raises(VmdkError, match=msg):
        VmdkImage(build(tmp_path / "h.vmdk", [0] * 4, {}, **kw))


def test_descriptor_only_vmdk_refused(tmp_path):
    p = tmp_path / "d.vmdk"
    p.write_text('# Disk DescriptorFile\nversion=1\nRW 8192 FLAT "d-flat.vmdk" 0\n')
    assert sniff(str(p)) == "vmdk-descriptor"
    with pytest.raises(ValueError, match="descriptor"):
        open_image(str(p))
