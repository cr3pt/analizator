# FILE: src/analizator/fs/apfs_tree.py
"""Read-only file system over an APFS file-system tree at a chosen xid (T-010d2).

Used for snapshots: the snapshot's volume superblock gives the tree root, the volume object map
is searched for the newest version <= the snapshot xid. Unencrypted volumes only.
"""
import struct
from collections.abc import Iterator
from dataclasses import dataclass, field

from analizator.fs.apfs_crypto import SECTOR, DecryptingBlocks, VolumeKey
from analizator.fs.apfs_obj import ApfsFormatError, Blocks, Omap, walk_from

OBJ_ID_MASK = (1 << 60) - 1
T_INODE, T_XATTR, T_FILE_EXTENT, T_DIR_REC = 3, 4, 8, 9
ROOT_INO = 2
XF_DSTREAM, XF_SPARSE = 8, 13
XATTR_STREAM = 1
MAX_RECORDS = 1_000_000  # per object; bounds a hostile tree
MAX_EXTENTS = 1_000_000


@dataclass(slots=True)
class Inode:
    oid: int
    parent: int
    private_id: int
    btime: int
    mtime: int
    ctime: int
    atime: int
    internal_flags: int
    bsd_flags: int
    mode: int
    uid: int
    gid: int
    size: int = 0
    sparse_bytes: int = 0
    nlink: int = 1


@dataclass(slots=True)
class DirRec:
    name: str
    file_id: int
    date_added: int
    dtype: int


@dataclass(slots=True)
class Records:
    inode: Inode | None = None
    drecs: list[DirRec] = field(default_factory=list)
    xattrs: dict[str, tuple[int, bytes]] = field(default_factory=dict)


def _xfields(data: bytes) -> dict[int, bytes]:
    if len(data) < 4:
        return {}
    n, _ = struct.unpack_from("<HH", data)
    out: dict[int, bytes] = {}
    pos = 4 + 4 * n
    for i in range(n):
        if 4 + 4 * i + 4 > len(data):
            break
        t, _, size = struct.unpack_from("<BBH", data, 4 + 4 * i)
        out[t] = data[pos:pos + size]
        pos += (size + 7) & ~7
    return out


def parse_inode(oid: int, v: bytes) -> Inode:
    if len(v) < 92:
        raise ApfsFormatError(f"inode {oid}: record too short")
    (parent, private, btime, mtime, ctime, atime, iflags, nlink, _, _, bsd, uid, gid,
     mode) = struct.unpack_from("<QQQQQQQiIIIIIH", v)
    ino = Inode(oid, parent, private, btime, mtime, ctime, atime, iflags, bsd, mode, uid, gid,
                nlink=nlink)
    xf = _xfields(v[92:])
    if len(xf.get(XF_DSTREAM, b"")) >= 8:
        ino.size = struct.unpack_from("<Q", xf[XF_DSTREAM])[0]
    if len(xf.get(XF_SPARSE, b"")) >= 8:
        ino.sparse_bytes = struct.unpack_from("<Q", xf[XF_SPARSE])[0]
    return ino


class FsTree:
    """Records of one file-system tree, looked up by object id."""

    def __init__(self, blk: Blocks, omap_paddr: int, root_oid: int, max_xid: int | None,
                 hashed_names: bool, key: VolumeKey | None = None) -> None:
        self.hashed = hashed_names
        self.omap = Omap(blk, omap_paddr, max_xid)  # object maps are never encrypted
        # encrypted volume: tree nodes and file data are AES-XTS (apfs_crypto, T-010d5)
        self.blk: Blocks = DecryptingBlocks(blk, key) if key is not None else blk
        self.root = self.omap.lookup(root_oid)

    def raw(self, oid: int) -> Iterator[tuple[int, bytes, bytes]]:
        """(type, key, value) of every record of oid."""
        n = 0
        for k, v in walk_from(self.blk, self.root, self.omap.lookup,
                              lambda k: struct.unpack_from("<Q", k)[0] & OBJ_ID_MASK < oid):
            hdr, = struct.unpack_from("<Q", k)
            if hdr & OBJ_ID_MASK > oid:
                return
            if hdr & OBJ_ID_MASK == oid:
                yield hdr >> 60, k, v
                n += 1
                if n > MAX_RECORDS:
                    raise ApfsFormatError(f"object {oid}: too many records")

    def records(self, oid: int) -> Records:
        r = Records()
        for t, k, v in self.raw(oid):
            if t == T_INODE:
                r.inode = parse_inode(oid, v)
            elif t == T_DIR_REC:
                r.drecs.append(self._drec(k, v))
            elif t == T_XATTR and len(k) >= 10 and len(v) >= 4:
                nlen, = struct.unpack_from("<H", k, 8)
                name = k[10:10 + nlen].split(b"\0", 1)[0].decode("utf-8", "backslashreplace")
                flags, dlen = struct.unpack_from("<HH", v)
                r.xattrs[name] = (flags, v[4:4 + dlen])
        return r

    def _drec(self, k: bytes, v: bytes) -> DirRec:
        if self.hashed:
            nlen = struct.unpack_from("<I", k, 8)[0] & 0x3FF
            raw = k[12:12 + nlen]
        else:
            nlen, = struct.unpack_from("<H", k, 8)
            raw = k[10:10 + nlen]
        if len(v) < 18:
            raise ApfsFormatError("directory record too short")
        fid, added, flags = struct.unpack_from("<QQH", v)
        name = raw.split(b"\0", 1)[0].decode("utf-8", "backslashreplace")
        return DirRec(name, fid, added, flags & 0xF)

    def extents(self, private_id: int) -> list[tuple[int, int, int]]:
        """(logical offset, length, physical block or 0 for a hole), sorted by offset."""
        return [e[:3] for e in self.extents_crypto(private_id)]

    def extents_crypto(self, private_id: int) -> list[tuple[int, int, int, int]]:
        """extents() plus each extent's crypto_id (XTS tweak of its first sector)."""
        out = []
        for t, k, v in self.raw(private_id):
            if t == T_FILE_EXTENT and len(k) >= 16 and len(v) >= 16:
                logical, = struct.unpack_from("<Q", k, 8)
                lf, phys = struct.unpack_from("<QQ", v)
                crypto = struct.unpack_from("<Q", v, 16)[0] if len(v) >= 24 else 0
                out.append((logical, lf & ((1 << 56) - 1), phys, crypto))
                if len(out) > MAX_EXTENTS:
                    raise ApfsFormatError(f"object {private_id}: too many extents")
        return sorted(out)

    def read_stream(self, private_id: int, size: int, offset: int, n: int,
                    exts: list[tuple[int, int, int, int]] | None = None) -> bytes:
        n = max(0, min(n, size - offset))
        if not n:
            return b""
        out = bytearray(n)  # holes and gaps read as zeros (sparse files)
        bs = self.blk.bs
        for logical, length, phys, crypto in exts if exts is not None else self.extents_crypto(private_id):
            lo, hi = max(offset, logical), min(offset + n, logical + length)
            if lo >= hi or not phys:
                continue
            first = phys + (lo - logical) // bs
            skip = (lo - logical) % bs
            count = (skip + hi - lo + bs - 1) // bs
            if isinstance(self.blk, DecryptingBlocks):
                sector = (crypto + first - phys) * (bs // SECTOR)  # crypto_id counts blocks
                data = self.blk.read_tweak(first, count, sector)[skip:skip + hi - lo]
            else:
                data = self.blk.read(first, count)[skip:skip + hi - lo]
            out[lo - offset:lo - offset + len(data)] = data
        return bytes(out)
