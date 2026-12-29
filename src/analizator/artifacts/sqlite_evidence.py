"""Page-backed read-only SQLite access within the evidence worker.

The VFS never delegates a file operation to the OS, even for an attached DB,
journal or temporary file. Only parser-owned queries run against the snapshot.
"""
import sqlite3
import struct
from collections.abc import Iterator
from functools import lru_cache
from typing import Any

import apsw

from analizator.artifacts.sqlite_mem import SQLITE_MAGIC, ArtifactDbError
from analizator.contracts.protocols import FileSystem
from analizator.contracts.types import FileEntry
from analizator.preview.sqlite_wal import WAL_MAGIC, _checksum

_BLOCK = 128 << 10  # I/O/cache granularity, not a file-size limit.
_NAME = "/analizator-evidence.sqlite"


class _Reader:
    def __init__(self, fs: FileSystem, entry: FileEntry) -> None:
        self.entry = entry

        @lru_cache(maxsize=8)
        def block(start: int) -> bytes:
            end = min(start + _BLOCK, entry.size)
            chunks = bytearray()
            while start + len(chunks) < end:
                off = start + len(chunks)
                data = fs.read(entry.path, off, end - off)
                if not data or len(data) > end - off:
                    raise ArtifactDbError(f"{entry.path}: invalid or short read at byte {off}")
                chunks.extend(data)
            return bytes(chunks)

        self.block = block

    def read(self, offset: int, amount: int) -> bytes:
        if offset < 0 or amount < 0 or offset + amount > self.entry.size:
            raise ArtifactDbError(f"{self.entry.path}: read beyond source at byte {offset}")
        out = bytearray()
        while amount:
            start = offset - offset % _BLOCK
            take = min(amount, _BLOCK - (offset - start))
            out.extend(self.block(start)[offset - start:offset - start + take])
            offset += take
            amount -= take
        return bytes(out)


def _wal_index(reader: _Reader, page_size: int, base_size: int,
               errors: list[str]) -> tuple[dict[int, int], int, int]:
    """Keep offsets, not frame bytes. Publish offsets only at a valid commit."""
    path, size = reader.entry.path, reader.entry.size
    if not size:
        return {}, base_size, base_size
    if size < 32:
        raise ArtifactDbError("truncated WAL header")
    hdr = reader.read(0, 32)
    magic, version, page, _, s1, s2, c0, c1 = struct.unpack(">8I", hdr)
    if magic not in WAL_MAGIC or version != 3007000 or page != page_size:
        raise ArtifactDbError("invalid WAL header or mismatching page size")
    big = bool(magic & 1)
    check = _checksum(hdr[:24], big, 0, 0)
    if check != (c0, c1):
        raise ArtifactDbError("invalid WAL header checksum")
    committed: dict[int, int] = {}
    pending: dict[int, int] = {}
    frame_size = 24 + page_size
    logical_size = base_size
    off, committed_end = 32, 32
    try:
        while off + frame_size <= size:
            raw = reader.read(off, frame_size)
            number, count, salta, saltb, f0, f1 = struct.unpack_from(">6I", raw)
            if (salta, saltb) != (s1, s2) or not number or number > 0xFFFFFFFE:
                break
            check = _checksum(raw[:8] + raw[24:], big, *check)
            if check != (f0, f1) or count > 0xFFFFFFFE:
                break
            pending[number - 1] = off + 24
            off += frame_size
            if count:
                if count * page_size < logical_size:
                    committed = {n: pos for n, pos in committed.items() if n < count}
                committed.update((n, pos) for n, pos in pending.items() if n < count)
                pending.clear()
                logical_size = count * page_size
                base_size = min(base_size, logical_size)
                committed_end = off
    except (OSError, ValueError, LookupError) as exc:
        errors.append(f"{path}: WAL read failed at frame offset {off}: {exc}")
    if off < size:
        errors.append(f"{path}: nonmatching, damaged or truncated WAL tail at byte {off}; {size - off} bytes not applied")
    if committed_end < off:
        errors.append(f"{path}: ignored {((off - committed_end) // frame_size)} uncommitted WAL frames")
    return committed, logical_size, base_size


class _Snapshot:
    def __init__(self, fs: FileSystem, entry: FileEntry, errors: list[str]) -> None:
        self.main = _Reader(fs, entry)
        self.wal: _Reader | None = None
        self.pages: dict[int, int] = {}
        self.size = self.base_size = entry.size
        if entry.size < 100:
            raise ArtifactDbError("truncated SQLite header")
        hdr = self.main.read(0, 100)
        if not hdr.startswith(SQLITE_MAGIC):
            raise ArtifactDbError("not a SQLite database")
        self.page_size = int.from_bytes(hdr[16:18], "big")
        if self.page_size == 1:
            self.page_size = 65536
        if not 512 <= self.page_size <= 65536 or self.page_size & (self.page_size - 1):
            raise ArtifactDbError("invalid SQLite page size")
        if entry.size % self.page_size:
            errors.append(f"{entry.path}: SQLite main database ends inside a page")
        self.wal_mode = hdr[18:20] == b"\x02\x02"
        if not self.wal_mode:
            return
        path = entry.path + "-wal"
        try:
            wal = fs.stat(path)
            if wal.path != path or wal.kind != "file" or not wal.allocated or wal.size < 0:
                raise ArtifactDbError("WAL is not an allocated regular sibling")
            self.wal = _Reader(fs, wal)
            self.pages, self.size, self.base_size = _wal_index(self.wal, self.page_size, entry.size, errors)
        except (OSError, ValueError, LookupError, AttributeError) as exc:
            errors.append(f"{path}: only the main database could be analyzed ({exc})")

    def read(self, amount: int, offset: int) -> bytes:
        # Returning fewer bytes at logical EOF makes APSW report SHORT_READ.
        amount = max(0, min(amount, self.size - offset))
        out = bytearray()
        while amount:
            page, inside = divmod(offset, self.page_size)
            take = min(amount, self.page_size - inside)
            if self.wal is not None and (frame := self.pages.get(page)) is not None:
                data = self.wal.read(frame + inside, take)
            else:
                if offset + take > self.base_size:
                    raise ArtifactDbError(f"{self.main.entry.path}: missing SQLite page {page + 1}")
                data = self.main.read(offset, take)
            # Present rollback mode to SQLite. The page overlay already represents
            # the last validated WAL commit; it will never open its own sidecars.
            if self.wal_mode and offset < 20 and offset + take > 18:
                page_data = bytearray(data)
                for byte in range(max(offset, 18), min(offset + take, 20)):
                    page_data[byte - offset] = 1
                data = bytes(page_data)
            out.extend(data)
            offset += take
            amount -= take
        return bytes(out)

    def xRead(self, amount: int, offset: int) -> bytes:
        return self.read(amount, offset)

    def xFileSize(self) -> int:
        return self.size

    def xDeviceCharacteristics(self) -> int:
        return apsw.SQLITE_IOCAP_IMMUTABLE

    def xSectorSize(self) -> int:
        return 4096

    def xFileControl(self, op: int, ptr: int) -> bool:
        return False

    def xWrite(self, data: bytes, offset: int) -> None:
        raise apsw.ReadOnlyError("evidence VFS cannot write")

    def xTruncate(self, size: int) -> None:
        raise apsw.ReadOnlyError("evidence VFS cannot truncate")

    def xSync(self, flags: int) -> None:
        raise apsw.ReadOnlyError("evidence VFS cannot sync writes")

    def xClose(self) -> None:
        pass

    def xLock(self, level: int) -> None:
        pass

    def xUnlock(self, level: int) -> None:
        pass

    def xCheckReservedLock(self) -> bool:
        return False


class _VFS(apsw.VFS):
    def __init__(self, snapshot: _Snapshot) -> None:
        self.snapshot = snapshot
        self.name = f"analizator-evidence-{id(self):x}"
        super().__init__(self.name, "")

    def xOpen(self, name: Any, flags: list[int]) -> _Snapshot:
        path = name.filename() if isinstance(name, apsw.URIFilename) else name
        required = apsw.SQLITE_OPEN_MAIN_DB | apsw.SQLITE_OPEN_READONLY
        forbidden = apsw.SQLITE_OPEN_CREATE | apsw.SQLITE_OPEN_READWRITE | apsw.SQLITE_OPEN_DELETEONCLOSE
        if path != _NAME or flags[0] & required != required or flags[0] & forbidden:
            raise apsw.CantOpenError("only the read-only evidence snapshot is accessible")
        flags[1] = apsw.SQLITE_OPEN_READONLY
        return self.snapshot

    def xAccess(self, pathname: str, flags: int) -> bool:
        return False

    def xFullPathname(self, path: str) -> str:
        return path

    def xDelete(self, filename: str, syncdir: bool) -> None:
        raise apsw.ReadOnlyError("evidence VFS cannot delete")

    def xDlOpen(self, filename: str) -> int:
        return 0


class _Row(tuple):
    """Integer/slice and named column access, like sqlite3.Row."""

    names: tuple[str, ...]

    def __new__(cls, cursor: apsw.Cursor, values: tuple[Any, ...]) -> _Row:
        self = super().__new__(cls, values)
        self.names = tuple(name for name, _ in cursor.get_description())
        return self

    def __getitem__(self, key: Any) -> Any:
        if isinstance(key, str):
            key = self.names.index(key)
        return super().__getitem__(key)


def _authorize(action: int, arg1: str | None, arg2: str | None, db: str | None, source: str | None) -> int:
    if action in (apsw.SQLITE_READ, apsw.SQLITE_SELECT):
        return apsw.SQLITE_OK
    if action == apsw.SQLITE_FUNCTION and (arg2 or "").casefold() != "load_extension":
        return apsw.SQLITE_OK
    if action == apsw.SQLITE_PRAGMA and arg1 in ("table_info", "table_list"):
        return apsw.SQLITE_OK
    return apsw.SQLITE_DENY


class EvidenceDb:
    def __init__(self, vfs: _VFS) -> None:
        self.vfs = vfs
        self.con = apsw.Connection(_NAME, flags=apsw.SQLITE_OPEN_READONLY, vfs=vfs.name)
        try:
            self.con.config(apsw.SQLITE_DBCONFIG_DEFENSIVE, 1)
            self.con.config(apsw.SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0)
            self.con.config(apsw.SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION, 0)
            self.con.drop_modules(None)
            self.con.execute("PRAGMA query_only=ON")
            self.con.execute("PRAGMA temp_store=MEMORY")
            self.con.execute("PRAGMA cache_size=-2048")
            self.con.authorizer = _authorize
            self.con.row_trace = _Row
        except BaseException:
            self.con.close()
            raise

    def execute(self, query: str, bindings: Any = None) -> Iterator[_Row]:
        # A schema from evidence may name virtual tables. Do not initialize any.
        cursor = self.con.cursor()
        try:
            yield from cursor.execute(query, bindings, prepare_flags=apsw.SQLITE_PREPARE_NO_VTAB)
        except apsw.Error as exc:
            raise sqlite3.DatabaseError(str(exc)) from exc
        finally:
            cursor.close()

    def close(self) -> None:
        try:
            self.con.close()
        finally:
            self.vfs.unregister()


def open_evidence(fs: FileSystem, entry: FileEntry, errors: list[str]) -> EvidenceDb:
    vfs = _VFS(_Snapshot(fs, entry, errors))
    try:
        return EvidenceDb(vfs)
    except BaseException as exc:
        vfs.unregister()
        if isinstance(exc, apsw.Error):
            raise ArtifactDbError(f"cannot open SQLite database: {exc}") from exc
        raise
