# FILE: tests/vss_build.py
"""Builds a volume with Volume Shadow Copy metadata in memory (T-066 tests): header at 0x1E00,
one catalog block, per store a header (with information), one block-list block, one bitmap block
and data blocks. Offsets are in 16 KiB blocks of the volume."""
import struct
import uuid

from analizator.fs.vss import BLOCK, EPOCH_DELTA, VSS_GUID


def _hdr(record: int, cur: int) -> bytes:
    return VSS_GUID + struct.pack("<IIQQQQ", 1, record, 0, cur * BLOCK, 0, 0) + bytes(72)


def build(live: bytes, stores: list[dict]) -> bytes:
    """stores (oldest first): {"descs": [(orig_blk, rel, data_blk, flags, bitmap)], "data": {blk: bytes},
    "bitmap": set of blocks not in use}. rel/data_blk in blocks; data_blk 0 = offset 0."""
    vol = bytearray(live)
    vol[0x1E00:0x1E00 + 128] = VSS_GUID + struct.pack("<IIQQQQ", 1, 1, 0x1E00, 0x1E00, 0, BLOCK) + bytes(72)
    cat = bytearray(_hdr(2, 1)) + bytearray(BLOCK - 128)
    nxt = 2
    for k, st in enumerate(stores):
        sid = uuid.UUID(int=k + 1).bytes_le
        hdr, lst, bmp = nxt, nxt + 1, nxt + 2
        nxt += 3
        e2 = struct.pack("<QQ16sQQQ", 2, len(vol), sid, 0, 0x40, EPOCH_DELTA + (k + 1) * 10**10) + bytes(72)
        e3 = struct.pack("<QQ16sQQQQQQQ", 3, lst * BLOCK, sid, hdr * BLOCK, 0, bmp * BLOCK, 0, 0, 0, 0) + bytes(40)
        cat[128 + 256 * k:128 + 256 * k + 256] = e2 + e3
        info = bytes(16) + uuid.UUID(int=100 + k).bytes_le + uuid.UUID(int=200 + k).bytes_le
        name = "pc".encode("utf-16-le")
        info += struct.pack("<IIII", 0, 0, 0x420009, 0) + struct.pack("<H", len(name)) + name
        info += struct.pack("<H", len(name)) + name
        vol[hdr * BLOCK:(hdr + 1) * BLOCK] = (_hdr(4, hdr) + info).ljust(BLOCK, b"\0")
        body = b"".join(struct.pack("<QQQII", o * BLOCK, r * BLOCK, d * BLOCK, f, b) for o, r, d, f, b in st["descs"])
        vol[lst * BLOCK:(lst + 1) * BLOCK] = (_hdr(3, lst) + body).ljust(BLOCK, b"\0")
        bits = bytearray(BLOCK - 128)
        for b in st.get("bitmap", ()):
            bits[b // 8] |= 1 << (b % 8)
        vol[bmp * BLOCK:(bmp + 1) * BLOCK] = _hdr(6, bmp) + bits
        for blk, data in st.get("data", {}).items():
            vol[blk * BLOCK:(blk + 1) * BLOCK] = data
    vol[BLOCK:2 * BLOCK] = cat
    return bytes(vol)
