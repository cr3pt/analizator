"""Read-only guest bytes through the direct reader and worker file service."""
import struct

import pytest

from analizator.gui.wizard_plan import FORMAT_NAMES, check_image
from analizator.imageio import open_image, sniff
from analizator.partitions import scan
from analizator.worker.container import open_container
from analizator.worker.evidence import FileSetHandler
from tests.test_worker_container import Loop


def guest():
    mbr = bytearray(1024)
    mbr[450] = 7
    struct.pack_into("<II", mbr, 454, 1, 7)
    mbr[510:512] = b"\x55\xaa"
    return bytes(mbr) + bytes(2048) + b"x" * 1024


def vdi(fixed=False, extra=0):
    raw = guest()
    h = bytearray(1024)
    struct.pack_into("<5I", h, 64, 0xBEDA107F, 0x10001, 400, 2 if fixed else 1, 0)
    struct.pack_into("<II", h, 340, 512, 1024)
    struct.pack_into("<I", h, 360, 512)
    struct.pack_into("<Q4I", h, 368, len(raw), 1024, extra, 4, 4 if fixed else 2)
    if fixed:
        struct.pack_into("<4I", h, 512, 0, 1, 2, 3)
        return h + raw
    struct.pack_into("<4I", h, 512, 1, 0xFFFFFFFF, 0xFFFFFFFE, 0)
    return h + b"a" * extra + raw[-1024:] + b"b" * extra + raw[:1024]


def hds(extended):
    h = bytearray(1024)
    magic = b"WithouFreSpacExt" if extended else b"WithoutFreeSpace"
    struct.pack_into("<16s5IQII", h, 0, magic, 2, 1, 4, 2, 4, 8, 0, 2)
    unit = 1 if extended else 2
    struct.pack_into("<4I", h, 64, unit, 0, 0, 2 * unit)
    return h + guest()[:1024] + guest()[-1024:]


@pytest.mark.parametrize("kind,data", [("vdi", vdi()), ("vdi", vdi(True)), ("vdi", vdi(extra=512)),
                                       ("hds", hds(False)), ("hds", hds(True))], ids=["dynamic", "fixed", "extra", "old", "ext"])
def test_virtual_disk(tmp_path, kind, data):
    p = tmp_path / "renamed.bin"
    p.write_bytes(data)
    path = str(p)
    assert sniff(path) == check_image(path) == kind
    assert kind in FORMAT_NAMES
    with open_image(path) as disk:
        assert disk.info().format == kind
        assert disk.read_at(0, 8192) == guest()
        assert disk.read_at(1023, 2056) == guest()[1023:3079]
        assert disk.read_at(4095, 10) == b"x"
        assert not disk.read_at(4096, 1)
        with pytest.raises(ValueError):
            disk.read_at(-1, 1)
    handler = FileSetHandler(kind, path)
    try:
        with open_container(Loop(handler), kind) as remote:
            assert remote.read_at(0, 4096) == guest()
            part, = scan(remote).partitions
            assert (part.offset, part.length) == (512, 3584)
    finally:
        handler.close()
    assert p.read_bytes() == data


@pytest.mark.parametrize("data,offset,value", [
    (vdi(), 76, 4), (vdi(), 424, 1), (vdi(), 344, 512), (vdi(), 376, 0),
    (vdi(), 512, 2), (hds(True), 64, 0xFFFFFFFF), (hds(False), 64, 1),
    (hds(True), 44, 0x746F6E59), (hds(False), 32, 0xFFFFFFFF),
])
def test_bad_map_or_header(tmp_path, data, offset, value):
    p = tmp_path / "bad"
    struct.pack_into("<I", data, offset, value)
    p.write_bytes(data)
    with pytest.raises(ValueError), open_image(str(p)) as disk:
        disk.read_at(0, 4096)


@pytest.mark.parametrize("data", [vdi(), hds(True)])
def test_truncated_block(tmp_path, data):
    p = tmp_path / "short"
    p.write_bytes(data[:-1])
    with open_image(str(p)) as disk, pytest.raises(ValueError):
        disk.read_at(0, 4096)


def test_vhd_fixed_and_dynamic(tmp_path):
    p = tmp_path / "disk"
    footer = bytearray(512)
    footer[:8] = b"conectix"
    struct.pack_into(">Q", footer, 48, 4096)
    struct.pack_into(">I", footer, 60, 2)
    p.write_bytes(guest() + footer)
    with open_image(str(p)) as disk:
        assert disk.read_at(0, 5000) == guest()
    struct.pack_into(">I", footer, 60, 3)
    struct.pack_into(">Q", footer, 16, 512)
    header = bytearray(1024)
    header[:8] = b"cxsparse"
    struct.pack_into(">Q", header, 16, 1536)
    struct.pack_into(">II", header, 28, 2, 2048)
    for sector in (0xFFFFFFFF, 9):
        table = struct.pack(">II", 4, sector).ljust(512, b"\0")
        p.write_bytes(footer + header + table + bytes(512) + guest()[:2048] + footer)
        with open_image(str(p)) as disk:
            assert disk.read_at(0, 2048) == guest()[:2048]
            if sector == 9:
                with pytest.raises(ValueError, match="outside"):
                    disk.read_at(2048, 512)
            else:
                assert disk.read_at(2048, 2048) == bytes(2048)


def test_vmdk_parent_and_missing_grain(tmp_path):
    p = tmp_path / "disk"
    header = bytearray(512)
    struct.pack_into("<4sIIQQQQIQQQ", header, 0, b"KDMV", 1, 0, 8, 8, 1, 1, 4, 0, 2, 0)
    for parent in (b"1234abcd", b"ffffffff"):
        descriptor = b"# Disk DescriptorFile\nparentCID=" + parent
        p.write_bytes(header + descriptor.ljust(512, b"\0") + struct.pack("<I", 3).ljust(512, b"\0")
                      + struct.pack("<I", 4).ljust(512, b"\0"))
        if parent == b"ffffffff":
            with open_image(str(p)) as disk, pytest.raises(ValueError, match="truncated"):
                disk.read_at(0, 512)
        else:
            with pytest.raises(ValueError, match="parent"):
                open_image(str(p))
