# FILE: tests/apfs_build.py
"""Tiny valid APFS container built in memory for tests of the own parser (T-010d3).

One volume, one leaf-root file-system tree: enough for clones, sparse files and firmlinks,
which the synthetic macOS image (linux-apfs-rw) does not produce.
Layout: 0 NXSB, 1 container omap, 2 its tree, 3 APSB, 4 volume omap, 5 its tree, 6 fs tree,
7.. file data.
"""
import struct
from dataclasses import dataclass, field

from analizator.fs.apfs_obj import fletcher64

BS = 4096
FS_ROOT_VOID, APSB_VOID = 1028, 1026
DATA0 = 7
S_IFDIR, S_IFREG = 0o040000, 0o100000


def _obj(body: bytearray, oid: int, otype: int, subtype: int = 0, xid: int = 1) -> bytes:
    struct.pack_into("<QQII", body, 8, oid, xid, otype, subtype)
    struct.pack_into("<Q", body, 0, fletcher64(bytes(body)))
    return bytes(body)


def _node(entries: list[tuple[bytes, bytes]], oid: int, fixed: bool) -> bytes:
    b = bytearray(BS)
    flags = 1 | 2 | (4 if fixed else 0)  # root, leaf
    step = 4 if fixed else 8
    toc_len = step * len(entries)
    key_base, val_end = 56 + toc_len, BS - 40
    koff = voff = 0
    for i, (k, v) in enumerate(entries):
        voff += len(v)
        if fixed:
            struct.pack_into("<HH", b, 56 + i * step, koff, voff)
        else:
            struct.pack_into("<HHHH", b, 56 + i * step, koff, len(k), voff, len(v))
        b[key_base + koff:key_base + koff + len(k)] = k
        b[val_end - voff:val_end - voff + len(v)] = v
        koff += len(k)
    struct.pack_into("<HHIHH", b, 32, flags, 0, len(entries), 0, toc_len)
    return _obj(b, oid, 0x40000002, 0xB if fixed else 0xE)


def _omap(tree_paddr: int, oid: int) -> bytes:
    b = bytearray(BS)
    struct.pack_into("<Q", b, 48, tree_paddr)
    return _obj(b, oid, 0x4000000B)


def _xfields(fields: list[tuple[int, bytes]]) -> bytes:
    head = struct.pack("<HH", len(fields), sum((len(d) + 7) & ~7 for _, d in fields))
    head += b"".join(struct.pack("<BBH", t, 0, len(d)) for t, d in fields)
    return head + b"".join(d + bytes(((len(d) + 7) & ~7) - len(d)) for _, d in fields)


@dataclass
class Tree:
    records: list[tuple[bytes, bytes]] = field(default_factory=list)
    data: list[bytes] = field(default_factory=list)

    def inode(self, oid: int, parent: int, name: str, mode: int, *, private: int | None = None,
              size: int = 0, iflags: int = 0, sparse: int = 0, t: int = 1_700_000_000_000_000_000) -> None:
        v = struct.pack("<QQQQQQQiIIIIIHHQ", parent, private or oid, t, t, t, t, iflags, 1, 0, 0, 0,
                        501, 20, mode, 0, 0)
        xf = [(4, name.encode() + b"\0")]
        if mode & S_IFREG:
            xf.append((8, struct.pack("<QQQQQ", size, (size + BS - 1) // BS * BS, 0, 0, 0)))
        if sparse:
            xf.append((13, struct.pack("<Q", sparse)))
        self.records.append((struct.pack("<Q", 3 << 60 | oid), v + _xfields(xf)))

    def drec(self, parent: int, name: str, child: int, dtype: int) -> None:
        n = name.encode() + b"\0"
        k = struct.pack("<QH", 9 << 60 | parent, len(n)) + n
        self.records.append((k, struct.pack("<QQH", child, 1_700_000_000_000_000_000, dtype)))

    def xattr(self, oid: int, name: str, value: bytes) -> None:
        n = name.encode() + b"\0"
        k = struct.pack("<QH", 4 << 60 | oid, len(n)) + n
        self.records.append((k, struct.pack("<HH", 2, len(value)) + value))

    def extent(self, private: int, logical: int, length: int, phys: int) -> None:
        k = struct.pack("<QQ", 8 << 60 | private, logical)
        self.records.append((k, struct.pack("<QQQ", length, phys, 0)))

    def block(self, content: bytes) -> int:
        """Data block number for content (one block)."""
        self.data.append(content.ljust(BS, b"\0")[:BS])
        return DATA0 + len(self.data) - 1


def build(tree: Tree, fs_flags: int = 1, name: str = "Macintosh HD") -> bytes:
    recs = sorted(tree.records, key=lambda r: (struct.unpack_from("<Q", r[0])[0] & ((1 << 60) - 1),
                                               struct.unpack_from("<Q", r[0])[0] >> 60, r[0][8:]))
    count = DATA0 + len(tree.data)
    nx = bytearray(BS)
    nx[32:36] = b"NXSB"
    struct.pack_into("<IQ", nx, 36, BS, count)
    struct.pack_into("<Q", nx, 160, 1)
    struct.pack_into("<I", nx, 180, 100)
    struct.pack_into("<Q", nx, 184, APSB_VOID)
    sb = bytearray(BS)
    sb[32:36] = b"APSB"
    struct.pack_into("<QQ", sb, 128, 4, FS_ROOT_VOID)
    struct.pack_into("<Q", sb, 264, fs_flags)
    sb[240:256] = bytes(range(16))
    sb[704:704 + len(name)] = name.encode()
    omap_ent = [(struct.pack("<QQ", APSB_VOID, 1), struct.pack("<IIQ", 0, BS, 3))]
    vomap_ent = [(struct.pack("<QQ", FS_ROOT_VOID, 1), struct.pack("<IIQ", 0, BS, 6))]
    blocks = [_obj(nx, 1, 0x80000001), _omap(2, 2), _node(omap_ent, 3, True), _obj(sb, APSB_VOID, 0xD),
              _omap(5, 5), _node(vomap_ent, 6, True), _node(recs, FS_ROOT_VOID, False), *tree.data]
    return b"".join(blocks)


class Src:
    def __init__(self, raw: bytes) -> None:
        self.raw, self.size = raw, len(raw)

    def read_at(self, off: int, n: int) -> bytes:
        return self.raw[off:off + n]
