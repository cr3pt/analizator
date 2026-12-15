# FILE: tests/apfs_build.py
"""Tiny valid APFS container built in memory for tests of the own parser (T-010d3, T-010d5).

One volume, one leaf-root file-system tree: enough for clones, sparse files and firmlinks,
which the synthetic macOS image (linux-apfs-rw) does not produce; optionally one snapshot (an
older tree) and software encryption with a password (keybags, wrapped KEK/VEK, AES-XTS).
Layout: 0 NXSB, 1 container omap, 2 its tree, 3 APSB, 4 volume omap, 5 its tree, 6 fs tree,
7 snapshot fs tree, 8 snapshot metadata tree, 9 snapshot APSB, 10 container keybag,
11 volume keybag, 12.. file data.
"""
import hashlib
import struct
from dataclasses import dataclass, field

from analizator.fs.apfs_obj import fletcher64

BS = 4096
FS_ROOT_VOID, APSB_VOID = 1028, 1026
DATA0 = 12
VOL_UUID, NX_UUID, USER_UUID = bytes(range(16)), bytes(range(16, 32)), bytes(range(32, 48))
SNAP_XID, LIVE_XID = 2, 5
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
        self.records.append((k, struct.pack("<QQQ", length, phys, phys)))  # crypto_id = block at write

    def block(self, content: bytes) -> int:
        """Data block number for content (one block)."""
        self.data.append(content.ljust(BS, b"\0")[:BS])
        return DATA0 + len(self.data) - 1


def _sorted(tree: Tree) -> list[tuple[bytes, bytes]]:
    return sorted(tree.records, key=lambda r: (struct.unpack_from("<Q", r[0])[0] & ((1 << 60) - 1),
                                               struct.unpack_from("<Q", r[0])[0] >> 60, r[0][8:]))


def _xts(key1: bytes, key2: bytes, data: bytes, sector: int) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    out = bytearray()
    enc2 = Cipher(algorithms.AES(key2), modes.ECB()).encryptor()
    enc1 = Cipher(algorithms.AES(key1), modes.ECB()).encryptor()
    for i in range(0, len(data), 512):
        t = int.from_bytes(enc2.update((sector + i // 512).to_bytes(16, "little")), "little")
        for j in range(i, i + 512, 16):
            x = (int.from_bytes(data[j:j + 16], "little") ^ t).to_bytes(16, "little")
            out += (int.from_bytes(enc1.update(x), "little") ^ t).to_bytes(16, "little")
            t = ((t << 1) ^ 0x87) & ((1 << 128) - 1) if t >> 127 else t << 1
    return bytes(out)


def _der(tag: int, value: bytes) -> bytes:
    assert len(value) < 0x80
    return bytes([tag, len(value)]) + value


def _keybag(entries: list[tuple[bytes, int, bytes]], otype: bytes, paddr: int, uuid: bytes) -> bytes:
    body = bytearray(BS)
    body[24:28] = otype
    pos = 48
    for u, tag, data in entries:
        body[pos:pos + 24] = u + struct.pack("<HHI", tag, len(data), 0)
        body[pos + 24:pos + 24 + len(data)] = data
        pos = (pos + 24 + len(data) + 15) & ~15
    struct.pack_into("<HHI", body, 32, 2, len(entries), pos - 32)
    return _xts(uuid, uuid, bytes(body), paddr * BS // 512)


def _crypto(password: str) -> tuple[bytes, bytes, bytes]:
    """(container keybag, volume keybag, VEK)."""
    from cryptography.hazmat.primitives.keywrap import aes_key_wrap

    vek, kek, salt, iters = bytes(range(100, 132)), bytes(range(200, 232)), b"s" * 16, 1000
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iters, 32)
    kek_blob = _der(0x30, _der(0xA3, _der(0x81, USER_UUID) + _der(0x82, bytes(8)) + _der(0x83, aes_key_wrap(dk, kek))
                                + _der(0x84, iters.to_bytes(2, "big")) + _der(0x85, salt)))
    vek_blob = _der(0x30, _der(0xA3, _der(0x81, VOL_UUID) + _der(0x82, bytes(8)) + _der(0x83, aes_key_wrap(kek, vek))))
    ckb = _keybag([(VOL_UUID, 2, vek_blob), (VOL_UUID, 3, struct.pack("<QQ", 11, 1))], b"syek", 10, NX_UUID)
    vkb = _keybag([(USER_UUID, 3, kek_blob)], b"scer", 11, VOL_UUID)
    return ckb, vkb, vek


def _apsb(fs_flags: int, name: str, snaps: int, oid: int, xid: int) -> bytes:
    sb = bytearray(BS)
    sb[32:36] = b"APSB"
    struct.pack_into("<QQQQ", sb, 128, 4, FS_ROOT_VOID, 0, 8 if snaps else 0)
    struct.pack_into("<Q", sb, 216, snaps)
    struct.pack_into("<Q", sb, 264, fs_flags)
    sb[240:256] = VOL_UUID
    sb[704:704 + len(name)] = name.encode()
    return _obj(sb, oid, 0xD, xid=xid)


def build(tree: Tree, name: str = "Macintosh HD", *, snapshot: Tree | None = None,
          snap_name: str = "snap-1", password: str | None = None) -> bytes:
    """Container bytes; `snapshot` = the tree as it was at SNAP_XID (its data blocks go in `tree`)."""
    count = DATA0 + len(tree.data)
    nx = bytearray(BS)
    nx[32:36] = b"NXSB"
    struct.pack_into("<IQ", nx, 36, BS, count)
    nx[72:88] = NX_UUID
    struct.pack_into("<Q", nx, 160, 1)
    struct.pack_into("<I", nx, 180, 100)
    struct.pack_into("<Q", nx, 184, APSB_VOID)
    fs_flags = 1 if password is None else 8  # APFS_FS_UNENCRYPTED / APFS_FS_ONEKEY
    blank = bytes(BS)
    ckb = vkb = blank
    if password is not None:
        struct.pack_into("<QQ", nx, 1296, 10, 1)
        ckb, vkb, vek = _crypto(password)
    omap_ent = [(struct.pack("<QQ", APSB_VOID, LIVE_XID), struct.pack("<IIQ", 0, BS, 3))]
    vflag = 0 if password is None else 4  # OMAP_VAL_ENCRYPTED
    vomap_ent = [(struct.pack("<QQ", FS_ROOT_VOID, LIVE_XID), struct.pack("<IIQ", vflag, BS, 6))]
    snap_blocks = [blank, blank, blank]
    if snapshot is not None:
        vomap_ent.insert(0, (struct.pack("<QQ", FS_ROOT_VOID, SNAP_XID), struct.pack("<IIQ", vflag, BS, 7)))
        nm = snap_name.encode() + b"\0"
        meta = struct.pack("<QQQQQIIH", 0, 9, 1_700_000_100_000_000_000, 1_700_000_100_000_000_000, 0, 0, 0,
                           len(nm)) + nm
        snap_blocks = [_node(_sorted(snapshot), FS_ROOT_VOID, False), _node([(struct.pack("<Q", 1 << 60 | SNAP_XID), meta)], 8, False),
                       _apsb(fs_flags, name, 0, APSB_VOID, SNAP_XID)]
    blocks = [_obj(nx, 1, 0x80000001, xid=LIVE_XID), _omap(2, 2), _node(omap_ent, 3, True),
              _apsb(fs_flags, name, 1 if snapshot else 0, APSB_VOID, LIVE_XID), _omap(5, 5), _node(vomap_ent, 6, True),
              _node(_sorted(tree), FS_ROOT_VOID, False), *snap_blocks, ckb, vkb, *tree.data]
    if password is not None:
        for i in [6, 7] + list(range(DATA0, count)):
            blocks[i] = _xts(vek[:16], vek[16:], blocks[i], i * BS // 512)
    return b"".join(blocks)


class Src:
    def __init__(self, raw: bytes) -> None:
        self.raw, self.size = raw, len(raw)

    def read_at(self, off: int, n: int) -> bytes:
        return self.raw[off:off + n]
