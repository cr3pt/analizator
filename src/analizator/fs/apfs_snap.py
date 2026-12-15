# FILE: src/analizator/fs/apfs_snap.py
"""APFS volumes and their snapshots from own metadata parsing (T-010d1).

libfsapfs-python has no snapshot API; this lists snapshots of each volume (name, xid, create and
change time, volume superblock) so that apfs_tree can open the file system as it was then.
"""
import struct
from collections.abc import Iterator
from dataclasses import dataclass
from typing import TYPE_CHECKING

from analizator.fs.apfs_obj import (
    T_FS,
    ApfsFormatError,
    Blocks,
    Container,
    Omap,
    open_container,
    walk_from,
)

if TYPE_CHECKING:
    from analizator.contracts.protocols import ImageSource

APFS_TYPE_SNAP_METADATA = 1
OBJ_ID_MASK = (1 << 60) - 1
INCOMPAT_CASE_INSENSITIVE, INCOMPAT_NORM_INSENSITIVE = 0x1, 0x8
MAX_SNAPSHOTS = 10_000


@dataclass(frozen=True, slots=True)
class Snapshot:
    name: str
    xid: int
    create_ns: int
    change_ns: int
    sblock_paddr: int
    inum: int
    flags: int


@dataclass(frozen=True, slots=True)
class VolumeSb:
    index: int
    name: str
    role: int
    incompat: int
    omap_paddr: int
    root_tree_oid: int
    snap_tree_paddr: int
    num_snapshots: int
    xid: int
    fs_flags: int
    uuid: bytes

    @property
    def hashed_names(self) -> bool:
        return bool(self.incompat & (INCOMPAT_CASE_INSENSITIVE | INCOMPAT_NORM_INSENSITIVE))


def parse_volume_sb(b: bytes, index: int) -> VolumeSb:
    if b[32:36] != b"APSB":
        raise ApfsFormatError("no APSB magic")
    incompat, = struct.unpack_from("<Q", b, 56)
    omap, root, _, snap_tree = struct.unpack_from("<QQQQ", b, 128)
    nsnap, = struct.unpack_from("<Q", b, 216)
    name = b[704:960].split(b"\0", 1)[0].decode("utf-8", "backslashreplace")
    role, = struct.unpack_from("<H", b, 964)
    xid, = struct.unpack_from("<Q", b, 16)
    fs_flags, = struct.unpack_from("<Q", b, 264)
    return VolumeSb(index, name, role, incompat, omap, root, snap_tree, nsnap, xid, fs_flags, b[240:256])


class ApfsContainer:
    """Container opened read-only through an ImageSource window."""

    def __init__(self, src: ImageSource, offset: int, length: int) -> None:
        self.blk, self.nx = open_container(src, offset, length)
        self.omap = Omap(self.blk, self.nx.omap_oid)

    @property
    def info(self) -> Container:
        return self.nx

    def volumes(self) -> list[VolumeSb]:
        out = []
        for i, oid in enumerate(self.nx.fs_oids):
            out.append(parse_volume_sb(self.blk.obj(self.omap.lookup(oid), T_FS), i))
        return out

    def volume(self, index: int) -> VolumeSb:
        vols = self.volumes()
        if not 0 <= index < len(vols):
            raise ApfsFormatError(f"no APFS volume {index}; available: 0..{len(vols) - 1}")
        return vols[index]

    def snapshots(self, vol: VolumeSb) -> list[Snapshot]:
        if not vol.snap_tree_paddr:
            return []
        return sorted(_snapshots(self.blk, vol.snap_tree_paddr), key=lambda s: s.xid)

    def snapshot_sb(self, vol: VolumeSb, snap: Snapshot) -> VolumeSb:
        sb = parse_volume_sb(self.blk.obj(snap.sblock_paddr, T_FS), vol.index)
        if sb.uuid != vol.uuid:
            raise ApfsFormatError(f"snapshot {snap.name}: superblock of another volume")
        return sb

    def find_snapshot(self, vol: VolumeSb, spec: str) -> Snapshot:
        """Snapshot by exact name or by xid (decimal)."""
        snaps = self.snapshots(vol)
        for s in snaps:
            if s.name == spec or (spec.isdigit() and int(spec) == s.xid):
                return s
        names = ", ".join(s.name for s in snaps) or "none"
        raise ApfsFormatError(f"no snapshot {spec!r} on volume {vol.index}; available: {names}")


def _snapshots(blk: Blocks, tree: int) -> Iterator[Snapshot]:
    n = 0
    for k, v in walk_from(blk, tree, lambda x: x, lambda k: False):
        hdr, = struct.unpack_from("<Q", k)
        if hdr >> 60 != APFS_TYPE_SNAP_METADATA or len(v) < 50:
            continue
        _, sblock, ctime, mtime, inum, _, flags, nlen = struct.unpack_from("<QQQQQIIH", v)
        name = v[50:50 + nlen].split(b"\0", 1)[0].decode("utf-8", "backslashreplace")
        yield Snapshot(name, hdr & OBJ_ID_MASK, ctime, mtime, sblock, inum, flags)
        n += 1
        if n >= MAX_SNAPSHOTS:
            raise ApfsFormatError("too many snapshots")
