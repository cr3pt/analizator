import struct
import uuid
import zlib

from analizator.contracts.types import ImageInfo
from analizator.partitions import scan

APFS = "7C3457EF-0000-11AA-AA11-00306543ECAC"
MSDATA = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7"


class Mem:
    def __init__(self, data, sector=512):
        self.data, self.sector = bytes(data), sector

    def info(self):
        return ImageInfo("mem", len(self.data), "raw", self.sector)

    def read_at(self, offset, size):
        return self.data[offset : offset + size]

    def close(self):
        pass


def mbr_entry(buf, slot, ptype, start, count, status=0, base=446):
    o = base + 16 * slot
    buf[o] = status
    buf[o + 4] = ptype
    struct.pack_into("<II", buf, o + 8, start, count)


def sig(buf, off=510):
    buf[off : off + 2] = b"\x55\xaa"


def _hdr(my, alt, elba, ecrc, n):
    h = bytearray(92)
    h[0:8] = b"EFI PART"
    struct.pack_into("<II", h, 8, 0x00010000, 92)
    struct.pack_into("<QQQQ", h, 24, my, alt, 6, n - 6)
    struct.pack_into("<QIII", h, 72, elba, 8, 128, ecrc)
    struct.pack_into("<I", h, 16, zlib.crc32(bytes(h)))
    return h


def build_gpt(sector=512, n=100, parts=(), bad_primary=False, bad_backup=False):
    img = bytearray(n * sector)
    mbr = bytearray(512)
    mbr_entry(mbr, 0, 0xEE, 1, n - 1)
    sig(mbr)
    img[:512] = mbr
    arr = bytearray(8 * 128)
    for i, (tguid, first, last, name) in enumerate(parts):
        o = i * 128
        arr[o : o + 16] = uuid.UUID(tguid).bytes_le
        arr[o + 16 : o + 32] = uuid.uuid4().bytes_le
        struct.pack_into("<QQQ", arr, o + 32, first, last, 0)
        nm = name.encode("utf-16le")
        arr[o + 56 : o + 56 + len(nm)] = nm
    ecrc = zlib.crc32(bytes(arr))
    esec = -(-len(arr) // sector)
    belba = n - 1 - esec
    img[2 * sector : 2 * sector + len(arr)] = arr
    img[belba * sector : belba * sector + len(arr)] = arr
    img[sector : sector + 92] = _hdr(1, n - 1, 2, ecrc, n)
    img[(n - 1) * sector : (n - 1) * sector + 92] = _hdr(n - 1, 1, belba, ecrc, n)
    if bad_primary:
        img[sector + 40] ^= 0xFF
    if bad_backup:
        img[(n - 1) * sector + 40] ^= 0xFF
    return img


PARTS = [(APFS, 10, 19, "Container"), (MSDATA, 20, 49, "Data")]


def test_gpt_512():
    t = scan(Mem(build_gpt(parts=PARTS)))
    assert t.scheme == "gpt" and t.warnings == ()
    a, b = t.partitions
    assert (a.offset, a.length, a.label, a.type_id) == (10 * 512, 10 * 512, "Container", APFS)
    assert (b.offset, b.length, b.index) == (20 * 512, 30 * 512, 2)


def test_gpt_4096_sectors():
    t = scan(Mem(build_gpt(sector=4096, parts=PARTS), sector=4096))
    assert t.scheme == "gpt" and t.partitions[0].offset == 10 * 4096


def test_gpt_primary_corrupt_uses_backup():
    t = scan(Mem(build_gpt(parts=PARTS, bad_primary=True)))
    assert t.scheme == "gpt" and len(t.partitions) == 2
    assert any("backup" in w for w in t.warnings)


def test_gpt_both_corrupt_falls_back_to_protective_mbr():
    img = build_gpt(parts=PARTS, bad_primary=True, bad_backup=True)
    t = scan(Mem(img))
    assert t.scheme == "mbr" and t.partitions[0].type_id == "EE"
    assert any("protective" in w for w in t.warnings)


def test_mbr_primary():
    img = bytearray(100 * 512)
    mbr_entry(img, 0, 0x0C, 2048, 1000, status=0x80)
    mbr_entry(img, 1, 0x83, 4096, 500)
    sig(img)
    t = scan(Mem(img))
    assert t.scheme == "mbr" and [p.type_id for p in t.partitions] == ["0C", "83"]
    assert t.partitions[1].offset == 4096 * 512 and t.partitions[1].length == 500 * 512


def test_mbr_extended_logicals():
    img = bytearray(11000 * 512)
    mbr_entry(img, 0, 0x0C, 2048, 1000)
    mbr_entry(img, 1, 0x05, 10000, 900)
    sig(img)
    e1 = 10000 * 512
    mbr_entry(img, 0, 0x83, 63, 100, base=e1 + 446)
    mbr_entry(img, 1, 0x05, 500, 200, base=e1 + 446)
    sig(img, e1 + 510)
    e2 = 10500 * 512
    mbr_entry(img, 0, 0x07, 63, 100, base=e2 + 446)
    sig(img, e2 + 510)
    t = scan(Mem(img))
    logical = [p for p in t.partitions if p.index >= 5]
    assert [(p.index, p.offset, p.type_id) for p in logical] == [
        (5, 10063 * 512, "83"),
        (6, 10563 * 512, "07"),
    ]
    assert t.warnings == ()


def test_mbr_ebr_loop_detected():
    img = bytearray(11000 * 512)
    mbr_entry(img, 0, 0x05, 10000, 900)
    sig(img)
    e1 = 10000 * 512
    mbr_entry(img, 0, 0x83, 63, 100, base=e1 + 446)
    mbr_entry(img, 1, 0x05, 0, 200, base=e1 + 446)
    sig(img, e1 + 510)
    t = scan(Mem(img))
    assert any("loop" in w for w in t.warnings) and len(t.partitions) == 1


def test_fat_boot_sector_is_not_mbr():
    img = bytearray(100 * 512)
    img[0:3] = b"\xeb\x3c\x90"
    img[446] = 0x0E
    img[446 + 4] = 0x0C
    struct.pack_into("<II", img, 446 + 8, 1, 10)
    sig(img)
    assert scan(Mem(img)).scheme is None


def test_apm():
    img = bytearray(2000 * 512)
    img[0:2] = b"ER"
    struct.pack_into(">H", img, 2, 512)

    def pm(i, start, n, name, typ):
        o = 512 * i
        img[o : o + 2] = b"PM"
        struct.pack_into(">III", img, o + 4, 3, start, n)
        img[o + 16 : o + 16 + len(name)] = name
        img[o + 48 : o + 48 + len(typ)] = typ

    pm(1, 1, 63, b"Apple", b"Apple_partition_map")
    pm(2, 64, 1000, b"Macintosh HD", b"Apple_HFS")
    pm(3, 1064, 900, b"", b"Apple_Free")
    t = scan(Mem(img))
    assert t.scheme == "apm" and len(t.partitions) == 2
    hfs = t.partitions[1]
    assert (hfs.offset, hfs.length, hfs.type_id, hfs.label) == (
        64 * 512, 1000 * 512, "Apple_HFS", "Macintosh HD")


def test_blank_image_has_no_table():
    t = scan(Mem(bytes(100 * 512)))
    assert t.scheme is None and t.partitions == ()
