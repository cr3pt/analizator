# FILE: tests/test_imageio_qcow2.py
"""Synthetic qcow2 images: zero/unallocated clusters, capped compressed clusters, refused features (T-008g)."""
import struct
import zlib

import pytest

from analizator.imageio.qcow2 import Qcow2Error, Qcow2Image

BITS = 9  # 512-byte clusters keep the files tiny


def image(path, l2: list[int], clusters: dict[int, bytes], version=3, backing=0, crypt=0, bits=BITS,
          incompat=0, size=4096):
    h = bytearray(512)
    struct.pack_into(">4sIQIIQIIQ", h, 0, b"QFI\xfb", version, backing, 0, bits, size, crypt, 1, 512)
    struct.pack_into(">QQQII", h, 72, incompat, 0, 0, 4, 104)
    data = h + struct.pack(">Q", 1024).ljust(512, b"\0") + struct.pack(f">{len(l2)}Q", *l2).ljust(512, b"\0")
    for off, payload in sorted(clusters.items()):
        data += bytes(off - len(data)) + payload
    path.write_bytes(bytes(data) + bytes(-len(data) % 512))
    return str(path)


def test_plain_zero_and_holes(tmp_path):
    p = image(tmp_path / "a.qcow2", [0, (1 << 63) | 1536, 1536 | 1, 0], {1536: b"Q" * 512})
    with Qcow2Image(p) as img:
        assert img.info().size == 4096
        assert img.read_at(510, 4) == b"\0\0QQ"
        assert img.read_at(1024, 512) == bytes(512)  # zero flag wins over the offset
        assert img.read_at(4000, 500) == bytes(96)


def test_compressed_cluster_capped(tmp_path):
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    bomb = c.compress(b"Z" * (1 << 20)) + c.flush()
    x = 62 - (BITS - 8)
    sectors = -(-len(bomb) // 512)
    entry = (1 << 62) | ((sectors - 1) << x) | 1536
    with Qcow2Image(image(tmp_path / "c.qcow2", [entry], {1536: bomb})) as img:
        assert img.read_at(0, 1024) == b"Z" * 512 + bytes(512)


@pytest.mark.parametrize("kw,msg", [
    ({"backing": 600}, "backing file"),
    ({"crypt": 1}, "encrypted"),
    ({"bits": 30}, "cluster size"),
    ({"version": 1}, "version"),
    ({"incompat": 1 << 2}, "features"),
    ({"incompat": 1 << 40}, "features"),
    ({"size": 1 << 40}, "L1 table"),
])
def test_refused(tmp_path, kw, msg):
    with pytest.raises(Qcow2Error, match=msg):
        Qcow2Image(image(tmp_path / "r.qcow2", [0], {}, **kw))
