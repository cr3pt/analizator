# FILE: src/analizator/fs/apfs_snapfs.py
"""FileSystem (contracts.protocols) over an APFS snapshot, from own parsing (T-010d2).

Paths, kinds and times follow fs/apfs.py (libfsapfs) so that the live volume and a snapshot can
be compared. Encrypted volumes are unlocked by apfs_crypto (software encryption, password or
recovery key); decmpfs-compressed files are decoded by apfs_decmpfs.
"""
import stat
from collections.abc import Iterator
from typing import TYPE_CHECKING

from analizator.contracts.types import FileEntry
from analizator.fs.apfs_crypto import unlock_volume
from analizator.fs.apfs_decmpfs import UF_COMPRESSED, DecmpfsError, decmpfs_size, read_compressed
from analizator.fs.apfs_obj import ApfsFormatError
from analizator.fs.apfs_snap import ApfsContainer, Snapshot
from analizator.fs.apfs_tree import ROOT_INO, XATTR_STREAM, FsTree, Inode, Records
from analizator.fs.export_xattr import ExportXattr

if TYPE_CHECKING:
    from analizator.contracts.protocols import ImageSource

MAX_DEPTH = 256
MAX_ATTR = 1 << 20
FS_UNENCRYPTED = 0x1
SYMLINK_XATTR = "com.apple.fs.symlink"


def _kind(mode: int) -> str:
    if stat.S_ISREG(mode):
        return "file"
    if stat.S_ISDIR(mode):
        return "dir"
    if stat.S_ISLNK(mode):
        return "symlink"
    return "other"


def _t(v: int) -> int | None:
    return v or None


class ApfsSnapshotFileSystem:
    fs_type = "apfs"

    def __init__(self, src: ImageSource, offset: int, length: int, volume: int, snapshot: str | None,
                 password: str | None = None) -> None:
        """snapshot=None: the live volume (own parser instead of libfsapfs, for apfs_meta).
        password: password or personal recovery key of an encrypted volume (T-010d5)."""
        self.errors: list[str] = []
        self.container = ApfsContainer(src, offset, length)
        vol = self.container.volume(volume)
        self.snapshot: Snapshot | None = None
        sb, max_xid = vol, None
        if snapshot is not None:
            self.snapshot = self.container.find_snapshot(vol, snapshot)
            sb, max_xid = self.container.snapshot_sb(vol, self.snapshot), self.snapshot.xid
        key = None
        if not vol.fs_flags & FS_UNENCRYPTED:
            if password is None:
                raise ApfsFormatError(f"volume {volume} is encrypted and locked (see --password-prompt)")
            key = unlock_volume(self.container.blk, self.container.blk.read(0), vol.uuid, password)
        self.volume_name = vol.name
        self.tree = FsTree(self.container.blk, vol.omap_paddr, sb.root_tree_oid, max_xid, sb.hashed_names, key)
        self._cache: dict[str, tuple[int, Records]] = {}

    def _resolve(self, path: str) -> tuple[str, Records]:
        norm = "/" + path.strip("/")
        if norm in self._cache:
            return norm, self._cache[norm][1]
        rec = self.tree.records(ROOT_INO)
        for part in [p for p in norm.split("/") if p]:
            fold = self.tree.hashed
            match = [d for d in rec.drecs if d.name == part or (fold and d.name.casefold() == part.casefold())]
            if not match:
                raise FileNotFoundError(path)
            rec = self.tree.records(match[0].file_id)
        if rec.inode is None:
            raise FileNotFoundError(path)
        if len(self._cache) > 64:
            self._cache.clear()
        self._cache[norm] = (rec.inode.oid, rec)
        return norm, rec

    def _size(self, ino: Inode, rec: Records) -> int:
        if stat.S_ISLNK(ino.mode) and SYMLINK_XATTR in rec.xattrs:
            return len(self._link(rec))
        if ino.bsd_flags & UF_COMPRESSED and "com.apple.decmpfs" in rec.xattrs:
            try:
                return decmpfs_size(rec.xattrs["com.apple.decmpfs"][1])
            except DecmpfsError:
                pass
        return ino.size

    def _entry(self, path: str, rec: Records) -> FileEntry:
        ino = rec.inode
        assert ino is not None
        kind = _kind(ino.mode)
        size = self._size(ino, rec) if kind in ("file", "symlink") else 0
        return FileEntry(path, ino.oid, kind, size, True,  # type: ignore[arg-type]
                         _t(ino.mtime), _t(ino.atime), _t(ino.ctime), _t(ino.btime))

    def walk(self, path: str = "/") -> Iterator[FileEntry]:
        norm, rec = self._resolve(path)
        stack = [(rec, norm, 0)]
        seen: set[int] = set()
        while stack:
            d, dpath, depth = stack.pop()
            subdirs: list[tuple[Records, str, int]] = []
            for dr in sorted(d.drecs, key=lambda x: x.name):
                child = dpath.rstrip("/") + "/" + dr.name
                try:
                    kr = self.tree.records(dr.file_id)
                except ApfsFormatError as exc:
                    self.errors.append(f"cannot read {child}: {exc}")
                    continue
                if kr.inode is None:
                    self.errors.append(f"no inode for {child} (id {dr.file_id})")
                    continue
                entry = self._entry(child, kr)
                yield entry
                if entry.kind == "dir" and entry.inode not in seen:
                    seen.add(entry.inode)
                    if depth < MAX_DEPTH:
                        subdirs.append((kr, child, depth + 1))
                    else:
                        self.errors.append(f"max depth reached at {child}")
            stack.extend(reversed(subdirs))

    def stat(self, path: str) -> FileEntry:
        norm, rec = self._resolve(path)
        return self._entry(norm, rec)

    def read(self, path: str, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0:
            raise ValueError("offset and size must be non-negative")
        _, rec = self._resolve(path)
        ino = rec.inode
        assert ino is not None
        if stat.S_ISLNK(ino.mode) and SYMLINK_XATTR in rec.xattrs:
            return self._link(rec)[offset:offset + size]
        if ino.bsd_flags & UF_COMPRESSED and "com.apple.decmpfs" in rec.xattrs:
            return read_compressed(rec.xattrs["com.apple.decmpfs"][1],
                                   lambda o, n: self._xattr_data(rec, "com.apple.ResourceFork", o, n),
                                   offset, size)
        return self.tree.read_stream(ino.private_id, ino.size, offset, size)

    def _link(self, rec: Records) -> bytes:
        return self._xattr_data(rec, SYMLINK_XATTR).split(b"\0", 1)[0]

    def _xattr_data(self, rec: Records, name: str, offset: int = 0, n: int = MAX_ATTR) -> bytes:
        flags, data = rec.xattrs[name]
        if not flags & XATTR_STREAM:
            return data[offset:offset + n]
        oid, size = self._attribute_extent(name, data)
        return self.tree.read_stream(oid, size, offset, n)

    @staticmethod
    def _attribute_extent(name: str, data: bytes) -> tuple[int, int]:
        if len(data) < 16:
            raise ApfsFormatError(f"xattr {name}: bad stream reference")
        return int.from_bytes(data[:8], "little"), int.from_bytes(data[8:16], "little")

    def xattrs(self, path: str) -> dict[str, bytes]:
        _, rec = self._resolve(path)
        out = {}
        for name in rec.xattrs:
            if name in ("com.apple.decmpfs", SYMLINK_XATTR):
                continue
            out[name] = self._xattr_data(rec, name, 0, MAX_ATTR)
        return out

    def export_xattrs(self, entry: FileEntry, maximum: int) -> Iterator[ExportXattr]:
        _, rec = self._resolve(entry.path)
        for name, (flags, data) in rec.xattrs.items():
            try:
                size = self._attribute_extent(name, data)[1] if flags & XATTR_STREAM else len(data)
            except ApfsFormatError as exc:
                yield ExportXattr(name, 0, None, str(exc)[:300])
                continue
            yield ExportXattr.read(name, size, maximum, lambda n, key=name: self._xattr_data(rec, key, 0, n))

    def meta_tree(self) -> FsTree:
        return self.tree

    def added_time_ns(self, path: str) -> int | None:
        norm = "/" + path.strip("/")
        if norm == "/":
            return None
        parent, name = norm.rsplit("/", 1)
        _, prec = self._resolve(parent or "/")
        for d in prec.drecs:
            if d.name == name:
                return _t(d.date_added)
        return None
