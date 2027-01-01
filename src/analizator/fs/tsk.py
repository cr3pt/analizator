"""FileSystem adapter over pytsk3 (NTFS, ext2/3/4, FAT, exFAT, HFS+).

All I/O goes through ImageSource.read_at, so the evidence stays read-only (SPEC 4.1).
Names that are not valid UTF-8 are rendered with backslash escapes.
"""
from collections.abc import Iterator
from types import ModuleType
from typing import TYPE_CHECKING, Any

from analizator.contracts.types import FileEntry, Partition
from analizator.fs.export_xattr import ExportXattr, XattrRef
from analizator.fs.ext_xattr import ExtXattrError, ExtXattrs
from analizator.native_core import kernel

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem, ImageSource

_walk_tsk = kernel("TskWalk")
NS = 1_000_000_000
MAX_DEPTH = 256
MAX_ATTR = 1 << 20
_FS_NAMES = ("NTFS", "FAT12", "FAT16", "FAT32", "EXFAT", "EXT2", "EXT3", "EXT4", "HFS")


class FilesystemOpenError(Exception):
    pass


def load_pytsk3() -> ModuleType:
    try:
        import pytsk3
    except ImportError as exc:
        raise RuntimeError("pytsk3 is not installed (pip install pytsk3)") from exc
    return pytsk3


def _make_img(tsk: Any, src: ImageSource) -> Any:
    size = src.info().size

    class _Img(tsk.Img_Info):  # type: ignore[misc]
        def __init__(self) -> None:
            super().__init__(url="", type=tsk.TSK_IMG_TYPE_EXTERNAL)

        def read(self, offset: int, length: int) -> bytes:
            return src.read_at(offset, length)

        def get_size(self) -> int:
            return size

        def close(self) -> None:
            pass

    return _Img()


def _ts(meta: Any, name: str) -> int | None:
    secs = getattr(meta, name, 0) or 0
    if not secs:
        return None
    return int(secs) * NS + int(getattr(meta, f"{name}_nano", 0) or 0)


def _norm(path: str) -> str:
    return "/" + path.strip("/")


def ntfs_stream_parts(path: str) -> tuple[str, str] | None:
    base, sep, name = path.rpartition(":")
    return (base, name) if sep and "/" not in name else None


class TskFileSystem:
    def __init__(self, src: ImageSource, partition: Partition, tsk: Any = None) -> None:
        self._tsk = tsk or load_pytsk3()
        self._img = _make_img(self._tsk, src)
        self.errors: list[str] = []
        try:
            self._fs = self._tsk.FS_Info(self._img, offset=partition.offset)
        except OSError as exc:
            raise FilesystemOpenError(f"offset {partition.offset}: {exc}") from exc
        self.fs_type = self._type_name()
        self._src, self._offset = src, partition.offset
        self._ext: ExtXattrs | None = None

    def _type_name(self) -> str:
        ftype = self._fs.info.ftype
        for n in _FS_NAMES:
            if getattr(self._tsk, f"TSK_FS_TYPE_{n}", None) == ftype:
                return n.lower()
        return "unknown"

    def _kind(self, mtype: Any) -> str:
        t = self._tsk
        if mtype == t.TSK_FS_META_TYPE_REG:
            return "file"
        if mtype == t.TSK_FS_META_TYPE_DIR:
            return "dir"
        if mtype == t.TSK_FS_META_TYPE_LNK:
            return "symlink"
        return "other"

    def _entry(self, path: str, meta: Any, allocated: bool = True) -> FileEntry:
        if meta is None:
            return FileEntry(path, 0, "other", 0, False)
        return FileEntry(
            path, int(meta.addr), self._kind(meta.type), int(meta.size), allocated,  # type: ignore[arg-type]
            _ts(meta, "mtime"), _ts(meta, "atime"), _ts(meta, "ctime"), _ts(meta, "crtime"),
        )

    def walk(self, path: str = "/") -> Iterator[FileEntry]:
        yield from self._walk(path, recursive=True)

    def direct_children(self, path: str) -> Iterator[FileEntry]:
        yield from self._walk(path, recursive=False)

    def _walk(self, path: str, *, recursive: bool) -> Iterator[FileEntry]:
        if _walk_tsk:
            yield from _walk_tsk(self, _norm(path), recursive, MAX_DEPTH)
            return
        stack = [(_norm(path), 0)]
        seen: set[int] = set()
        while stack:
            dpath, depth = stack.pop()
            try:
                directory = self._fs.open_dir(path=dpath)
            except OSError as exc:
                self.errors.append(f"cannot open directory {dpath}: {exc}")
                continue
            subdirs: list[tuple[str, int]] = []
            for e in directory:
                if e.info.name is None:
                    continue
                name = e.info.name.name.decode("utf-8", "backslashreplace")
                if name in (".", ".."):
                    continue
                allocated = e.info.name.flags != self._tsk.TSK_FS_NAME_FLAG_UNALLOC
                entry = self._entry(dpath.rstrip("/") + "/" + name, e.info.meta, allocated)
                yield entry
                if self.fs_type == "ntfs" and entry.kind == "file" and allocated:
                    yield from self._streams(e, entry)
                if recursive and entry.kind == "dir" and allocated and entry.inode not in seen:
                    seen.add(entry.inode)
                    if depth < MAX_DEPTH:
                        subdirs.append((entry.path, depth + 1))
                    else:
                        self.errors.append(f"max depth reached at {entry.path}")
            stack.extend(reversed(subdirs))

    def _named_data(self, f: Any) -> Iterator[tuple[str, Any]]:
        """NTFS alternate data streams: named $DATA attributes of an open file."""
        for attr in f:
            raw = attr.info.name
            if attr.info.type == self._tsk.TSK_FS_ATTR_TYPE_NTFS_DATA and raw:
                yield (raw.decode("utf-8", "backslashreplace") if isinstance(raw, bytes) else str(raw)), attr

    def _streams(self, f: Any, entry: FileEntry) -> Iterator[FileEntry]:
        try:
            for name, attr in self._named_data(f):
                yield FileEntry(f"{entry.path}:{name}", entry.inode, "file", int(attr.info.size), True,
                                entry.mtime_ns, entry.atime_ns, entry.ctime_ns, entry.btime_ns)
        except OSError as exc:
            self.errors.append(f"cannot list streams of {entry.path}: {exc}")

    def _stream(self, path: str) -> tuple[Any, Any | None]:
        """(file, ADS attribute or None). "file:name" addresses a stream only on NTFS, where ':'
        cannot appear in names; elsewhere ':' is an ordinary character."""
        stream = ntfs_stream_parts(path) if self.fs_type == "ntfs" else None
        if stream is None:
            return self._open(path), None
        base, name = stream
        f = self._open(base)
        for n, attr in self._named_data(f):
            if n == name:
                return f, attr
        raise FileNotFoundError(path)

    def alternate_streams(self, entry: FileEntry) -> Iterator[FileEntry]:
        """List named streams of a selected allocated regular file; not a second directory walk."""
        if self.fs_type == "ntfs" and entry.allocated and entry.kind == "file" and ntfs_stream_parts(entry.path) is None:
            try:
                yield from self._streams(self._open(entry.path), entry)
            except OSError as exc:
                self.errors.append(f"cannot open streams of {entry.path}: {exc}")

    def _open(self, path: str) -> Any:
        try:
            return self._fs.open(_norm(path))
        except OSError as exc:
            raise FileNotFoundError(path) from exc

    def stat(self, path: str) -> FileEntry:
        f, attr = self._stream(path)
        meta = f.info.meta
        allocated = meta is not None and not (
            int(meta.flags) & int(self._tsk.TSK_FS_META_FLAG_UNALLOC)
        )
        e = self._entry(_norm(path), meta, allocated)
        if attr is None:
            return e
        return FileEntry(e.path, e.inode, "file", int(attr.info.size), e.allocated,
                         e.mtime_ns, e.atime_ns, e.ctime_ns, e.btime_ns)

    @staticmethod
    def _read_stream(f: Any, attr: Any, offset: int, n: int) -> bytes:
        if not n:
            return b""
        if attr is None:
            return bytes(f.read_random(offset, n))
        return bytes(f.read_random(offset, n, attr.info.type, attr.info.id))

    def read(self, path: str, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0:
            raise ValueError("offset and size must be non-negative")
        f, attr = self._stream(path)
        total = int(attr.info.size if attr is not None else f.info.meta.size)
        n = min(size, max(0, total - offset))
        return self._read_stream(f, attr, offset, n)

    def logical_data_ranges(self, entry: FileEntry) -> list[tuple[int, int]] | None:
        """Verified non-hole logical byte ranges on ext; None requires a full logical read."""
        if self.fs_type not in ("ext2", "ext3", "ext4") or not entry.allocated or entry.kind != "file":
            return None
        try:
            file = self._open(entry.path)
            meta = file.info.meta
            if int(meta.addr) != entry.inode or int(meta.size) != entry.size:
                return None
            attrs = [a for a in file if a.info.type == self._tsk.TSK_FS_ATTR_TYPE_DEFAULT and not a.info.name]
            if len(attrs) != 1 or int(attrs[0].info.size) != entry.size:
                return None
            attr = attrs[0]
            if int(attr.info.flags) & int(self._tsk.TSK_FS_ATTR_NONRES) == 0:
                return None
            bs, total = int(self._fs.info.block_size), int(self._fs.info.block_count)
            if bs <= 0 or total <= 0:
                return None
            covered = 0
            ranges: list[tuple[int, int]] = []
            for run in attr:
                off, count, flags = int(run.offset), int(run.len), int(run.flags)
                if off != covered or count <= 0:
                    return None
                if flags == 0:
                    physical = int(run.addr)
                    if physical < 0 or physical + count > total:
                        return None
                    start, end = off * bs, min(entry.size, (off + count) * bs)
                    if ranges and ranges[-1][1] == start:
                        ranges[-1] = ranges[-1][0], end
                    elif start < end:
                        ranges.append((start, end))
                        if len(ranges) > 65_536:
                            # Limit only this optional index. Read the logical stream instead.
                            return None
                elif flags != 0x2:  # explicit TSK_FS_ATTR_RUN_FLAG_SPARSE only
                    return None
                covered += count
                if covered * bs >= entry.size:
                    return ranges
        except (AttributeError, OSError, TypeError, ValueError):
            return None
        return None

    def stream_chunks(self, path: str, size: int, chunk_size: int) -> Iterator[bytes]:
        """Resolve the path and its optional NTFS named stream once for sequential reading."""
        if chunk_size <= 0 or size < 0:
            raise ValueError("invalid sequential read length")
        if not size:
            return
        f, attr = self._stream(path)
        total = int(attr.info.size if attr is not None else f.info.meta.size)
        offset = 0
        while offset < size:
            n = min(chunk_size, size - offset, max(0, total - offset))
            data = self._read_stream(f, attr, offset, n)
            if not data:
                raise OSError(f"short read at {offset}")
            if len(data) > n:
                raise OSError(f"read exceeded requested size at {offset}")
            offset += len(data)
            yield data

    def read_header(self, entry: FileEntry, size: int) -> bytes:
        """Use the address from this walk. Named NTFS streams require attribute lookup."""
        if (self.fs_type in ("ntfs", "ext2", "ext3", "ext4") and entry.inode > 0
                and not (self.fs_type == "ntfs" and ":" in entry.path)):
            try:
                data = self.read_inode(entry.inode, 0, size)
                if len(data) == min(size, entry.size):
                    return data
            except OSError:
                pass
        return self.read(entry.path, 0, size)

    def deleted_size(self, inode: int) -> int | None:
        """Size of a deleted file's content, or None if its metadata entry was reused (T-033)."""
        try:
            meta = self._fs.open_meta(inode=inode).info.meta
        except OSError:
            return None
        if meta is None or not int(meta.flags) & int(self._tsk.TSK_FS_META_FLAG_UNALLOC):
            return None
        return int(meta.size)

    def read_inode(self, inode: int, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0:
            raise ValueError("offset and size must be non-negative")
        f = self._fs.open_meta(inode=inode)
        n = min(size, max(0, int(f.info.meta.size) - offset))
        return bytes(f.read_random(offset, n)) if n else b""

    def read_attr(self, path: str, attr_type: int, name: str, limit: int) -> bytes | None:
        """Whole attribute `attr_type` named `name` ("" = unnamed) of a file, at most `limit` bytes;
        None if absent. NTFS index attributes ($INDEX_ROOT/$INDEX_ALLOCATION/$BITMAP) have no
        $DATA path, so the view index parser (T-052g) reads them here."""
        f = self._open(path)
        for attr in f:
            if int(attr.info.type) != attr_type:
                continue
            raw = attr.info.name or b""
            if (raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)) != name:
                continue
            n = min(int(attr.info.size), limit)
            return bytes(f.read_random(0, n, attr.info.type, attr.info.id)) if n else b""
        return None

    def _named_attr_refs(self, f: Any, *, hfs_only: bool = False) -> Iterator[XattrRef]:
        rsrc = getattr(self._tsk, "TSK_FS_ATTR_TYPE_HFS_RSRC", 0x1101)
        extended = getattr(self._tsk, "TSK_FS_ATTR_TYPE_HFS_EXT_ATTR", -1)
        for attr in f:
            kind, ident, raw = attr.info.type, attr.info.id, attr.info.name
            if hfs_only and kind not in (rsrc, extended):
                continue
            if kind == rsrc and (raw or hfs_only):
                key = "com.apple.ResourceFork"
            elif raw:
                key = raw.decode("utf-8", "backslashreplace") if isinstance(raw, bytes) else str(raw)
            else:
                continue
            if hfs_only or key != "$I30":
                yield XattrRef(key, int(attr.info.size),
                               lambda n, t=kind, i=ident: f.read_random(0, n, t, i))

    def xattrs(self, path: str) -> dict[str, bytes]:
        f = self._open(path)
        out = {ref.name: ref.preview(MAX_ATTR) for ref in self._named_attr_refs(f)}
        if self.fs_type.startswith("ext") and f.info.meta is not None:
            out.update(self._ext_xattrs(path, int(f.info.meta.addr)))
        return out

    def export_xattrs(self, entry: FileEntry, maximum: int) -> Iterator[ExportXattr]:
        """Only ext and HFS+ xattrs, not NTFS named data or structural attributes."""
        if self.fs_type == "hfs":
            for ref in self._named_attr_refs(self._open(entry.path), hfs_only=True):
                yield ref.export(maximum)
            return
        if self.fs_type not in ("ext2", "ext3", "ext4"):
            return
        for attr in self._ext_reader().for_export(entry.inode).values():
            if attr.size > maximum:
                yield ExportXattr(attr.name, attr.size, None, f"xattr larger than {maximum} bytes")
            else:
                yield attr

    def _ext_reader(self) -> ExtXattrs:
        if self._ext is None:
            self._ext = ExtXattrs(self._src, self._offset)
        return self._ext

    def _ext_xattrs(self, path: str, inode: int) -> dict[str, bytes]:
        try:
            return self._ext_reader().read(inode)
        except ExtXattrError as exc:
            self.errors.append(f"xattrs of {path}: {exc}")
            return {}


class TskVolume:
    def __init__(self, src: ImageSource, partition: Partition, tsk: Any = None) -> None:
        self.partition = partition
        self._src, self._tsk = src, tsk

    def open_filesystem(self) -> FileSystem:
        return TskFileSystem(self._src, self.partition, self._tsk)
