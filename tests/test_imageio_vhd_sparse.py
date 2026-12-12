# FILE: tests/test_imageio_vhd_sparse.py
"""Synthetic VHD and .sparseimage files: mapping, holes and hostile headers (T-008d, T-008e)."""
import struct

import pytest

from analizator.imageio import open_image, sniff
from analizator.imageio.sparseimage import SparseImage
from analizator.imageio.vhd import VhdImage


def footer(size: int, disk_type: int, data_offset: int = 0xFFFFFFFFFFFFFFFF) -> bytes:
    f = bytearray(512)
    f[:8] = b"conectix"
    struct.pack_into(">Q", f, 16, data_offset)
    struct.pack_into(">QQ", f, 40, size, size)
    struct.pack_into(">I", f, 60, disk_type)
    return bytes(f)


def dynamic_vhd(path, bat: list[int], block: int = 4096, size: int = 8192, blocks: dict | None = None):
    head = bytearray(1024)
    head[:8] = b"cxsparse"
    struct.pack_into(">QQ", head, 8, 0xFFFFFFFFFFFFFFFF, 1536)
    struct.pack_into(">II", head, 28, len(bat), block)
    data = bytearray(footer(size, 3, 512) + head + struct.pack(f">{len(bat)}I", *bat))
    data += bytes(-len(data) % 512)
    for sec, payload in (blocks or {}).items():
        data += bytes(sec * 512 - len(data)) + bytes(512) + payload  # bitmap, then data
    path.write_bytes(bytes(data) + footer(size, 3, 512))
    return str(path)


def test_fixed_vhd(tmp_path):
    p = tmp_path / "f.vhd"
    p.write_bytes(b"A" * 1024 + footer(1024, 2))
    assert sniff(str(p)) == "vhd"
    with open_image(str(p)) as img:
        assert img.info().size == 1024 and img.read_at(1000, 100) == b"A" * 24


def test_dynamic_vhd_maps_blocks_and_holes(tmp_path):
    p = dynamic_vhd(tmp_path / "d.vhd", [0xFFFFFFFF, 4], blocks={4: b"B" * 4096})
    with VhdImage(p) as img:
        assert img.read_at(0, 4096) == bytes(4096)
        assert img.read_at(4090, 12) == bytes(6) + b"B" * 6
        assert img.read_at(8190, 10) == b"BB"


@pytest.mark.parametrize("bat,block,size,msg", [
    ([0xFFFFFFFF], 4096, 8192, "does not cover"),
    ([0xFFFFFFFF] * 2, 1000, 2000, "block size"),
])
def test_dynamic_vhd_rejects_bad_tables(tmp_path, bat, block, size, msg):
    with pytest.raises(ValueError, match=msg):
        VhdImage(dynamic_vhd(tmp_path / "x.vhd", bat, block, size))


def test_differencing_vhd_refused(tmp_path):
    p = tmp_path / "diff.vhd"
    p.write_bytes(footer(1024, 4, 512) + bytes(1024) + footer(1024, 4, 512))
    with pytest.raises(ValueError, match="differencing"):
        VhdImage(str(p))


def sparse(path, bands: list[int], sectors: int = 16, per_band: int = 8, payload: bytes = b""):
    h = bytearray(4096)
    h[:4] = b"sprs"
    struct.pack_into(">I", h, 8, per_band)
    struct.pack_into(">I", h, 16, sectors)
    struct.pack_into(">Q", h, 28, sectors)
    struct.pack_into(f">{len(bands)}I", h, 64, *bands)
    path.write_bytes(bytes(h) + payload)
    return str(path)


def test_sparseimage_band_order_and_holes(tmp_path):
    # Slot 0 holds band 2 (image offset 4096); band 1 was never written.
    p = sparse(tmp_path / "s.sparseimage", [2], payload=b"C" * 4096)
    assert sniff(p) == "sparseimage"
    with open_image(p) as img:
        assert img.info().size == 8192
        assert img.read_at(4094, 4) == bytes(2) + b"CC"
        assert img.read_at(8190, 100) == b"CC"


@pytest.mark.parametrize("bands,msg", [([1, 1], "bad band"), ([3], "bad band"), ([1], "outside")])
def test_sparseimage_rejects_hostile_maps(tmp_path, bands, msg):
    payload = b"" if msg == "outside" else bytes(8192)
    with pytest.raises(ValueError, match=msg):
        SparseImage(sparse(tmp_path / "h.sparseimage", bands, payload=payload))


def test_sparseimage_inconsistent_sizes(tmp_path):
    p = sparse(tmp_path / "i.sparseimage", [])
    data = bytearray(open(p, "rb").read())
    struct.pack_into(">Q", data, 28, 99)
    open(p, "wb").write(data)
    with pytest.raises(ValueError, match="inconsistent"):
        SparseImage(p)


def chained(path, nxt_first: int | None = None, seq: int = 0, nxt_second: int = 0):
    """Main header (slot 0 = band 1) + one continuation header at 8192 (slot 0 = band 3), 4 KiB bands."""
    h = bytearray(4096)
    h[:4] = b"sprs"
    struct.pack_into(">I", h, 8, 8)
    struct.pack_into(">Q", h, 28, 24)
    struct.pack_into(">I", h, 64, 1)
    struct.pack_into(">Q", h, 20, 8192 if nxt_first is None else nxt_first)
    c = bytearray(4096)
    c[:4] = b"sprs"
    struct.pack_into(">I", c, 4, seq)
    struct.pack_into(">Q", c, 12, nxt_second)
    struct.pack_into(">I", c, 56, 3)
    path.write_bytes(bytes(h) + b"A" * 4096 + bytes(c) + b"B" * 4096)
    return str(path)


def test_sparseimage_follows_continuation_headers(tmp_path):
    with SparseImage(chained(tmp_path / "c.sparseimage")) as img:
        assert img.info().size == 12288
        assert img.read_at(0, 12288) == b"A" * 4096 + bytes(4096) + b"B" * 4096


@pytest.mark.parametrize("kw,msg", [({"nxt_first": 100}, "header offset"), ({"nxt_first": 1 << 20}, "header offset"),
                                    ({"nxt_second": 8192}, "header offset"), ({"nxt_second": 4096}, "header offset"),
                                    ({"seq": 1}, "continuation"), ({"nxt_first": 4096}, "continuation")])
def test_sparseimage_rejects_hostile_chains(tmp_path, kw, msg):
    with pytest.raises(ValueError, match=msg):
        SparseImage(chained(tmp_path / "h.sparseimage", **kw))
