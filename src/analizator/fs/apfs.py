# FILE: src/analizator/fs/apfs.py
"""FileSystem adapter over libfsapfs-python (pyfsapfs) for one APFS volume (T-010b).

The container is read through ImageSource.read_at via a file-like wrapper: no mounting, no
paths to the evidence (SPEC 4.1, 4.2). Scope of libfsapfs-python 20261030 (T-010a): live volume,
xattrs, added time, encrypted volumes with password/recovery key; NO snapshots, NO deleted files.
APFS timestamps are nanoseconds since 1970 UTC, which is our internal format (INTERFACES.md).
"""
import io
import stat
from collections.abc import Iterator
from types import ModuleType
from typing import TYPE_CHECKING, Any

from analizator.contracts.types import FileEntry
from analizator.fs.export_xattr import ExportXattr, XattrRef

if TYPE_CHECKING:
    from analizator.contracts.protocols import ImageSource

MAX_DEPTH = 256
MAX_ATTR = 1 << 20
NXSB_MAGIC = b"NXSB"  # container superblock magic at offset 32


class ApfsOpenError(Exception):
    pass


def load_pyfsapfs() -> ModuleType:
    try:
        import pyfsapfs
    except ImportError as exc:
        raise RuntimeError("libfsapfs-python is not installed (pip install libfsapfs-python)") from exc
    return pyfsapfs


def is_apfs(src: ImageSource, offset: int = 0) -> bool:
    return src.read_at(offset + 32, 4) == NXSB_MAGIC


class SourceFile(io.RawIOBase):
    """Read-only, seekable file object over a window of an ImageSource (for libyal bindings)."""

    def __init__(self, src: ImageSource, offset: int, length: int) -> None:
        self._src, self._base, self._len, self._pos = src, offset, length, 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            size = self._len - self._pos
        n = max(0, min(size, self._len - self._pos))
        data = self._src.read_at(self._base + self._pos, n) if n else b""
        self._pos += len(data)
        return data

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        base = {io.SEEK_SET: 0, io.SEEK_CUR: self._pos, io.SEEK_END: self._len}[whence]
        if base + offset < 0:
            raise OSError("negative seek position")
        self._pos = base + offset
        return self._pos

    def tell(self) -> int:
        return self._pos

    def get_offset(self) -> int:
        return self._pos

    def get_size(self) -> int:
        return self._len


def _kind(mode: int) -> str:
    if stat.S_ISREG(mode):
        return "file"
    if stat.S_ISDIR(mode):
        return "dir"
    if stat.S_ISLNK(mode):
        return "symlink"
    return "other"


def _ts(e: Any, name: str) -> int | None:
    v = getattr(e, f"get_{name}_as_integer")()
    return int(v) if v else None


class ApfsFileSystem:
    fs_type = "apfs"

    def __init__(self, src: ImageSource, offset: int, length: int, volume: int = 0,
                 password: str | None = None, lib: Any = None, recovery_key: str | None = None) -> None:
        self._lib = lib or load_pyfsapfs()
        self.errors: list[str] = []
        self._file = SourceFile(src, offset, length)
        self._window = (src, offset, length, volume)
        self._secret = recovery_key if recovery_key is not None else password
        try:
            self._container = self._lib.container()
            self._container.open_file_object(self._file)
            n = self._container.get_number_of_volumes()
            if not 0 <= volume < n:
                raise ApfsOpenError(f"no APFS volume {volume}; available: 0..{n - 1}")
            self._vol = self._container.get_volume(volume)
        except OSError as exc:
            raise ApfsOpenError(str(exc)) from exc
        self.volume_name = str(self._vol.get_name() or "")
        if self._vol.is_locked():
            if password is None and recovery_key is None:
                raise ApfsOpenError(f"volume {volume} is encrypted and locked (see --password-prompt)")
            if recovery_key is not None:
                self._vol.set_recovery_password(recovery_key)
            else:
                self._vol.set_password(password)
            if not self._vol.unlock():
                raise ApfsOpenError(f"volume {volume}: unlock failed")

    def _entry(self, path: str, e: Any) -> FileEntry:
        mode = int(e.get_file_mode() or 0)
        kind = _kind(mode)
        size = int(e.get_size() or 0) if kind in ("file", "symlink") else 0
        return FileEntry(path, int(e.get_identifier()), kind, size, True,  # type: ignore[arg-type]
                         _ts(e, "modification_time"), _ts(e, "access_time"),
                         _ts(e, "inode_change_time"), _ts(e, "creation_time"))

    def _get(self, path: str) -> Any:
        norm = "/" + path.strip("/")
        try:
            e = self._vol.get_file_entry_by_path(norm)
        except OSError as exc:
            raise FileNotFoundError(path) from exc
        if e is None:
            raise FileNotFoundError(path)
        return e

    def direct_children(self, path: str) -> Iterator[FileEntry]:
        directory = self._get(path)
        base = path.rstrip("/")
        for i in range(directory.get_number_of_sub_file_entries()):
            child = directory.get_sub_file_entry(i)
            yield self._entry(f"{base}/{child.get_name()}", child)

    def walk(self, path: str = "/") -> Iterator[FileEntry]:
        stack = [(self._get(path), "/" + path.strip("/"), 0)]
        seen: set[int] = set()
        while stack:
            d, dpath, depth = stack.pop()
            subdirs: list[tuple[Any, str, int]] = []
            try:
                kids = [d.get_sub_file_entry(i) for i in range(d.get_number_of_sub_file_entries())]
            except OSError as exc:
                self.errors.append(f"cannot read directory {dpath}: {exc}")
                continue
            for k in kids:
                name = str(k.get_name())
                entry = self._entry(dpath.rstrip("/") + "/" + name, k)
                yield entry
                if entry.kind == "dir" and entry.inode not in seen:
                    seen.add(entry.inode)
                    if depth < MAX_DEPTH:
                        subdirs.append((k, entry.path, depth + 1))
                    else:
                        self.errors.append(f"max depth reached at {entry.path}")
            stack.extend(reversed(subdirs))

    def stat(self, path: str) -> FileEntry:
        return self._entry("/" + path.strip("/"), self._get(path))

    def read(self, path: str, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0:
            raise ValueError("offset and size must be non-negative")
        e = self._get(path)
        n = min(size, max(0, int(e.get_size() or 0) - offset))
        return bytes(e.read_buffer_at_offset(n, offset)) if n else b""

    def _xattr_refs(self, path: str) -> Iterator[XattrRef]:
        e = self._get(path)
        for i in range(e.get_number_of_extended_attributes()):
            a = e.get_extended_attribute(i)
            yield XattrRef(str(a.get_name()), int(a.get_size() or 0),
                           lambda n, attr=a: attr.read_buffer_at_offset(n, 0))

    def xattrs(self, path: str) -> dict[str, bytes]:
        return {ref.name: ref.preview(MAX_ATTR) for ref in self._xattr_refs(path)}

    def export_xattrs(self, entry: FileEntry, maximum: int) -> Iterator[ExportXattr]:
        for ref in self._xattr_refs(entry.path):
            yield ref.export(maximum)

    def added_time_ns(self, path: str) -> int | None:
        """macOS 'date added' (SPEC: added time); not part of FileEntry yet."""
        return _ts(self._get(path), "added_time")

    def meta_tree(self) -> Any:
        """The live volume's fs tree through the own parser (fs/apfs_meta: clones, sparse, firmlinks)."""
        from analizator.fs.apfs_snapfs import ApfsSnapshotFileSystem

        src, offset, length, volume = self._window
        return ApfsSnapshotFileSystem(src, offset, length, volume, None, self._secret).tree
