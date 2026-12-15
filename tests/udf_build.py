# FILE: tests/udf_build.py
"""Builds small UDF volumes in memory for tests/test_udf.py (T-069).

mkudffs only makes empty volumes and genisoimage only UDF 1.02, so the cases that matter for the
parser (metadata partition of UDF 2.50, EFE, long_ad, embedded data, continuation extents, sparse
extents, deleted entries, UTF-16 names) are written here directly after ECMA-167.
"""
import struct

BS = 2048
PART_START = 300
TS = struct.pack("<HhBBBBBBBB", (1 << 12) | 0, 2024, 5, 17, 10, 20, 30, 0, 0, 0)  # 2024-05-17 10:20:30 UTC
TS_NS = 1715941230 * 1_000_000_000


def tag(ident: int, loc: int, body: bytes) -> bytes:
    hdr = bytearray(struct.pack("<HHBBHHHI", ident, 3, 0, 0, 1, 0, 0, loc))
    hdr[4] = (sum(hdr[0:4]) + sum(hdr[5:16])) & 0xFF
    return bytes(hdr) + body


def block(data: bytes) -> bytes:
    assert len(data) <= BS
    return data + bytes(BS - len(data))


def d16(name: str) -> bytes:
    return b"\x10" + name.encode("utf-16-be")


def d8(name: str) -> bytes:
    return b"\x08" + name.encode("latin-1")


def long_ad(length: int, blk: int, part: int, kind: int = 0) -> bytes:
    return struct.pack("<IIH6x", (kind << 30) | length, blk, part)


def short_ad(length: int, blk: int, kind: int = 0) -> bytes:
    return struct.pack("<II", (kind << 30) | length, blk)


def fid(name: bytes, icb: bytes, flags: int = 0, loc: int = 0) -> bytes:
    body = struct.pack("<HBB", 1, flags, len(name)) + icb + struct.pack("<H", 0) + name
    out = tag(257, loc, body)
    return out + bytes(-len(out) % 4)


def entry(ftype: int, size: int, ads: bytes, ad_type: int, loc: int, extended: bool = False) -> bytes:
    icbtag = struct.pack("<IHHHBB6sH", 0, 4, 0, 1, 0, ftype, bytes(6), ad_type)
    common = icbtag + struct.pack("<IIIHBBIQ", 1000, 1000, 0x7FFF, 1, 0, 0, 0, size)
    if extended:
        body = (common + struct.pack("<QQ", size, (size + BS - 1) // BS) + TS * 4 + struct.pack("<II", 0, 0)
                + bytes(16) + bytes(16) + bytes(32) + struct.pack("<Q", loc) + struct.pack("<II", 0, len(ads)))
        return tag(266, loc, body + ads)
    body = (common + struct.pack("<Q", (size + BS - 1) // BS) + TS * 3 + struct.pack("<I", 0) + bytes(16)
            + bytes(32) + struct.pack("<Q", loc) + struct.pack("<II", 0, len(ads)))
    return tag(261, loc, body + ads)


class Builder:
    """meta=True: UDF 2.50 metadata partition (map 1) holds all descriptors; data stays in map 0."""

    def __init__(self, meta: bool) -> None:
        self.meta = meta
        self.blocks: dict[int, bytes] = {}  # physical partition lbn -> block
        self.meta_blocks: dict[int, bytes] = {}
        self.next_phys = 40 if meta else 1
        self.next_meta = 1

    def desc(self, data_fn) -> tuple[int, int]:  # (map index, lbn) of a new descriptor block
        if self.meta:
            lbn = self.next_meta
            self.next_meta += 1
            self.meta_blocks[lbn] = block(data_fn(lbn))
            return 1, lbn
        lbn = self.next_phys
        self.next_phys += 1
        self.blocks[lbn] = block(data_fn(lbn))
        return 0, lbn

    def data(self, payload: bytes) -> tuple[int, int]:
        lbn = self.next_phys
        n = max(1, (len(payload) + BS - 1) // BS)
        for i in range(n):
            self.blocks[lbn + i] = block(payload[i * BS:(i + 1) * BS])
        self.next_phys += n
        return lbn, len(payload)

    def file(self, payload: bytes, extended: bool = False) -> bytes:
        lbn, ln = self.data(payload)
        ads = long_ad(ln, lbn, 0)
        part, loc = self.desc(lambda at: entry(5, ln, ads, 1, at, extended))
        return long_ad(BS, loc, part)

    def embedded(self, payload: bytes) -> bytes:
        part, loc = self.desc(lambda at: entry(5, len(payload), payload, 3, at, True))
        return long_ad(BS, loc, part)

    def fragmented(self, parts: list[bytes], hole: int) -> bytes:
        """parts[0], a sparse hole, then parts[1:] behind an allocation extent descriptor."""
        ads = []
        for p in parts:
            lbn, ln = self.data(p)
            ads.append(long_ad(ln, lbn, 0))
        rest = b"".join(ads[1:])
        aed_part, aed = self.desc(lambda at: tag(258, at, struct.pack("<II", 0, len(rest)) + rest))
        first = ads[0] + long_ad(hole, 0, 0, kind=2) + long_ad(BS, aed, aed_part, kind=3)
        size = sum(map(len, parts)) + hole
        part, loc = self.desc(lambda at: entry(5, size, first, 1, at, True))
        return long_ad(BS, loc, part)

    def directory(self, children: list[tuple[bytes, bytes, int]]) -> bytes:
        fids = fid(b"", long_ad(BS, 0, 0), 0x0A) + b"".join(fid(n, icb, f) for n, icb, f in children)
        body_part, body_loc = self.desc(lambda _l: fids)
        part, loc = self.desc(lambda at: entry(4, len(fids), long_ad(len(fids), body_loc, body_part), 1, at))
        return long_ad(BS, loc, part)

    def image(self, root: bytes) -> bytes:
        fsd_body = bytes(400 - 16) + root + bytes(BS - 416)
        fsd_part, fsd_loc = self.desc(lambda at: tag(256, at, fsd_body[:BS - 16]))
        if self.meta:  # metadata file: physical blocks 1.. hold metadata blocks 0..
            for lbn, b in self.meta_blocks.items():
                self.blocks[1 + lbn] = b
            n = max(self.meta_blocks) + 1
            self.blocks[0] = block(entry(250, n * BS, short_ad(n * BS, 1), 0, 0, True))
        plen = max(self.blocks) + 1
        maps = struct.pack("<BBHH", 1, 6, 1, 0)
        if self.meta:
            ident = b"\0*UDF Metadata Partition".ljust(32, b"\0")
            maps += struct.pack("<BB2s", 2, 64, b"") + ident + struct.pack("<HHIIIIH6x", 1, 0, 0, 0, 0xFFFFFFFF, 32, 1)
        lvd = (struct.pack("<I", 1) + bytes(64) + d8("UDFTEST").ljust(127, b"\0") + bytes([8])
               + struct.pack("<I", BS) + bytes(32) + long_ad(BS, fsd_loc, fsd_part)
               + struct.pack("<II", len(maps), 2 if self.meta else 1) + bytes(32) + bytes(128) + bytes(8) + maps)
        pd = struct.pack("<IHH", 1, 1, 0) + bytes(32) + bytes(128) + struct.pack("<III", 1, PART_START, plen)
        img = bytearray((PART_START + plen) * BS)
        for i, ident in enumerate((b"BEA01", b"NSR03", b"TEA01")):
            img[(16 + i) * BS:(16 + i) * BS + 7] = b"\0" + ident + b"\1"
        avdp = struct.pack("<IIII", 4 * BS, 32, 4 * BS, 40)
        img[256 * BS:257 * BS] = block(tag(2, 256, avdp))
        for loc, ident, body in ((32, 5, pd), (33, 6, lvd), (34, 8, b"")):
            img[loc * BS:(loc + 1) * BS] = block(tag(ident, loc, body))
        for lbn, b in self.blocks.items():
            img[(PART_START + lbn) * BS:(PART_START + lbn + 1) * BS] = b
        return bytes(img)


def sample(meta: bool) -> tuple[bytes, dict[str, bytes]]:
    b = Builder(meta)
    big = [bytes([i]) * 5000 for i in (1, 2, 3)]
    files = {"/hello.txt": b"hello udf\n", "/emb.txt": b"tiny", "/Zażółć.txt": "zażółć".encode(),
             "/dir/sub/big.bin": big[0] + bytes(3 * BS) + big[1] + big[2]}
    sub = b.directory([(d8("big.bin"), b.fragmented(big, 3 * BS), 0)])
    dird = b.directory([(d8("sub"), sub, 0x02)])
    deleted = b.file(b"gone but readable")
    root = b.directory([(d8("hello.txt"), b.file(files["/hello.txt"]), 0),
                        (d8("emb.txt"), b.embedded(files["/emb.txt"]), 0),
                        (d16("Zażółć.txt"), b.file(files["/Zażółć.txt"], extended=True), 0),
                        (d8("dir"), dird, 0x02), (d8("deleted.txt"), deleted, 0x04)])
    return b.image(root), files
