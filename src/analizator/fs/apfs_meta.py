# FILE: src/analizator/fs/apfs_meta.py
"""APFS-only file metadata from the own parser (T-010d3): clones, sparse files, firmlinks.

libfsapfs-python exposes none of these. One pass over the file-system tree keeps the inodes
that matter (internal flags INODE_WAS_CLONED / INODE_WAS_EVER_CLONED / INODE_IS_SPARSE, the
sparse-bytes xfield, the com.apple.fs.firmlink xattr); clone partners are then found by
shared physical extents, holes by the extents of each sparse file.
"""
import struct
from dataclasses import dataclass, field

from analizator.fs.apfs_obj import ApfsFormatError, walk_from
from analizator.fs.apfs_tree import OBJ_ID_MASK, T_INODE, T_XATTR, FsTree, parse_inode

INODE_WAS_CLONED, INODE_IS_SPARSE, INODE_WAS_EVER_CLONED = 0x10, 0x200, 0x400
FIRMLINK_XATTR = "com.apple.fs.firmlink"
MAX_ITEMS = 100_000  # interesting inodes kept; the rest is reported as truncated
MAX_PARTNERS = 20
MAX_RECORDS = 50_000_000


@dataclass(slots=True)
class MetaItem:
    oid: int
    private_id: int = 0
    size: int = 0
    iflags: int = 0
    sparse_bytes: int = 0
    firmlink: str | None = None
    holes: int = 0
    hole_bytes: int = 0
    clone_partners: list[int] = field(default_factory=list)

    @property
    def cloned(self) -> bool:
        return bool(self.iflags & (INODE_WAS_CLONED | INODE_WAS_EVER_CLONED))

    @property
    def sparse(self) -> bool:
        return bool(self.iflags & INODE_IS_SPARSE or self.sparse_bytes)


@dataclass(slots=True)
class MetaScan:
    items: dict[int, MetaItem] = field(default_factory=dict)
    truncated: bool = False
    errors: list[str] = field(default_factory=list)


def _keep(scan: MetaScan, oid: int) -> MetaItem | None:
    it = scan.items.get(oid)
    if it is None:
        if len(scan.items) >= MAX_ITEMS:
            scan.truncated = True
            return None
        it = scan.items[oid] = MetaItem(oid)
    return it


def _record(scan: MetaScan, t: int, oid: int, k: bytes, v: bytes) -> None:
    if t == T_INODE:
        ino = parse_inode(oid, v)
        if ino.internal_flags & (INODE_WAS_CLONED | INODE_WAS_EVER_CLONED | INODE_IS_SPARSE) or ino.sparse_bytes:
            it = _keep(scan, oid)
            if it is not None:
                it.private_id, it.size = ino.private_id, ino.size
                it.iflags, it.sparse_bytes = ino.internal_flags, ino.sparse_bytes
    elif t == T_XATTR and len(k) >= 10 and len(v) >= 4:
        nlen, = struct.unpack_from("<H", k, 8)
        if k[10:10 + nlen].split(b"\0", 1)[0] != FIRMLINK_XATTR.encode():
            return
        flags, dlen = struct.unpack_from("<HH", v)
        if flags & 1:  # stream xattr: a firmlink target is always short and embedded
            return
        it = _keep(scan, oid)
        if it is not None:
            it.firmlink = v[4:4 + dlen].split(b"\0", 1)[0].decode("utf-8", "backslashreplace")


def scan_tree(tree: FsTree) -> MetaScan:
    scan = MetaScan()
    n = 0
    for k, v in walk_from(tree.blk, tree.root, tree.omap.lookup, lambda k: False):
        hdr, = struct.unpack_from("<Q", k)
        try:
            _record(scan, hdr >> 60, hdr & OBJ_ID_MASK, k, v)
        except (ApfsFormatError, struct.error) as exc:
            scan.errors.append(f"object {hdr & OBJ_ID_MASK}: {exc}")
        n += 1
        if n > MAX_RECORDS:
            raise ApfsFormatError("file-system tree: too many records")
    _extents(tree, scan)
    return scan


def _extents(tree: FsTree, scan: MetaScan) -> None:
    owners: dict[int, set[int]] = {}  # physical block of an extent -> cloned inodes using it
    for it in scan.items.values():
        if not (it.cloned or it.sparse) or not it.private_id:
            continue
        try:
            exts = tree.extents(it.private_id)
        except ApfsFormatError as exc:
            scan.errors.append(f"extents of {it.oid}: {exc}")
            continue
        if it.sparse:
            _holes(it, exts)
        if it.cloned:
            for _, _, phys in exts:
                if phys:
                    owners.setdefault(phys, set()).add(it.oid)
    for oids in owners.values():
        for oid in oids:
            it = scan.items[oid]
            for other in sorted(oids - {oid}):
                if other not in it.clone_partners and len(it.clone_partners) < MAX_PARTNERS:
                    it.clone_partners.append(other)


def _holes(it: MetaItem, exts: list[tuple[int, int, int]]) -> None:
    pos = 0
    for logical, length, phys in exts:
        if logical > pos:
            it.holes, it.hole_bytes = it.holes + 1, it.hole_bytes + logical - pos
        if not phys:
            it.holes, it.hole_bytes = it.holes + 1, it.hole_bytes + length
        pos = max(pos, logical + length)
    if it.size > pos:
        it.holes, it.hole_bytes = it.holes + 1, it.hole_bytes + it.size - pos


def parse_firmlinks(data: bytes) -> list[tuple[str, str]]:
    """/usr/share/firmlinks: 'system path<TAB>path on the Data volume' per line."""
    out = []
    for line in data.decode("utf-8", "backslashreplace").splitlines():
        src, sep, dst = line.partition("\t")
        if sep and src.strip():
            out.append((src.strip(), dst.strip()))
    return out
