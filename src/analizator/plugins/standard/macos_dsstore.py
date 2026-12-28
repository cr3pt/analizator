# FILE: src/analizator/plugins/standard/macos_dsstore.py
"""Finder .DS_Store ("Bud1" buddy allocator + B-tree) parser (T-015b).

Yields the file names Finder recorded for a folder; names no longer present in the folder are
flagged (deleted or moved files). Input is hostile: every offset, count and length is bounded,
cycles in the B-tree are detected, and errors become messages, never crashes.
"""
import struct
from collections.abc import Iterable, Iterator

from analizator.contracts.protocols import FileSystem
from analizator.contracts.types import Artifact, FileEntry

MODULE = "macos.dsstore"
MAX_FILE = 16 * 1024 * 1024
MAX_RECORDS = 100_000
MAX_NAME = 1024
MAX_USTR = 1 << 16
_FIXED = {b"long": 4, b"shor": 4, b"bool": 1, b"type": 4, b"comp": 8, b"dutc": 8}


class DsStoreError(ValueError):
    pass


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data = data

    def u32(self, off: int) -> int:
        if off < 0 or off + 4 > len(self.data):
            raise DsStoreError(f"read past end at {off}")
        return int(struct.unpack_from(">I", self.data, off)[0])

    def bytes_at(self, off: int, n: int) -> bytes:
        if off < 0 or n < 0 or off + n > len(self.data):
            raise DsStoreError(f"read past end at {off}+{n}")
        return self.data[off:off + n]


def _blocks(r: _Reader) -> tuple[list[int], dict[str, int]]:
    if r.bytes_at(0, 8) != b"\x00\x00\x00\x01Bud1":
        raise DsStoreError("not a .DS_Store (Bud1) file")
    root = r.u32(8) + 4
    count = r.u32(root)
    if count > 1 << 20:
        raise DsStoreError("too many blocks")
    addrs = [r.u32(root + 8 + 4 * i) for i in range(count)]
    toc_off = root + 8 + 4 * ((count + 255) // 256 * 256)
    toc: dict[str, int] = {}
    pos = toc_off + 4
    for _ in range(min(r.u32(toc_off), 256)):
        n = r.bytes_at(pos, 1)[0]
        name = r.bytes_at(pos + 1, n).decode("ascii", "replace")
        toc[name] = r.u32(pos + 1 + n)
        pos += 1 + n + 4
    return addrs, toc


def _block(r: _Reader, addrs: list[int], idx: int) -> int:
    if not 0 <= idx < len(addrs):
        raise DsStoreError(f"bad block index {idx}")
    return (addrs[idx] & ~0x1F) + 4


Record = tuple[str, str, str, object]  # file name, structure id, data type, value


def _record(r: _Reader, pos: int) -> tuple[Record, int]:
    n = r.u32(pos)
    if n > MAX_NAME:
        raise DsStoreError("file name too long")
    name = r.bytes_at(pos + 4, 2 * n).decode("utf-16-be", "replace")
    pos += 4 + 2 * n
    code = r.bytes_at(pos, 4).decode("latin-1")
    kind = r.bytes_at(pos + 4, 4)
    pos += 8
    value: object
    if kind in _FIXED:
        size = _FIXED[kind]
        raw = r.bytes_at(pos, size)
        value = raw if kind == b"type" else int.from_bytes(raw, "big")
        end = pos + size
    elif kind == b"blob":
        blob = r.bytes_at(pos + 4, r.u32(pos))
        value, end = blob, pos + 4 + len(blob)
    elif kind == b"ustr":
        n = r.u32(pos)
        if n > MAX_USTR:
            raise DsStoreError("string too long")
        value = r.bytes_at(pos + 4, 2 * n).decode("utf-16-be", "replace")
        end = pos + 4 + 2 * n
    else:
        raise DsStoreError(f"unknown record type {kind!r}")
    return (name, code, kind.decode("latin-1"), value), end


def parse(data: bytes) -> list[str]:
    """Unique file names in B-tree order."""
    return list(dict.fromkeys(rec[0] for rec in records(data)))


def put_back(data: bytes) -> dict[str, tuple[str | None, str | None]]:
    """Trash folder .DS_Store: name in Trash -> (original folder `ptbL`, original name `ptbN`)."""
    out: dict[str, tuple[str | None, str | None]] = {}
    for name, code, _, value in records(data):
        if code in ("ptbL", "ptbN") and isinstance(value, str):
            loc, orig = out.get(name, (None, None))
            out[name] = (value, orig) if code == "ptbL" else (loc, value)
    return out


def records(data: bytes) -> list[Record]:
    """All records in B-tree order."""
    if len(data) > MAX_FILE:
        raise DsStoreError("file too large")
    r = _Reader(data)
    addrs, toc = _blocks(r)
    if "DSDB" not in toc:
        raise DsStoreError("no DSDB entry")
    root_node = r.u32(_block(r, addrs, toc["DSDB"]))
    names: list[Record] = []
    stack: list[tuple[str, int | Record]] = [("node", root_node)]
    seen: set[int] = set()
    total = 0
    while stack:  # in-order traversal: child_i, record_i, ..., last child
        what, item = stack.pop()
        if isinstance(item, tuple):
            names.append(item)
            continue
        node = item
        if node in seen:
            raise DsStoreError("cycle in B-tree")
        seen.add(node)
        pos = _block(r, addrs, node)
        child, count = r.u32(pos), r.u32(pos + 4)
        total += count
        if total > MAX_RECORDS:
            raise DsStoreError("too many records")
        pos += 8
        todo: list[tuple[str, int | Record]] = []
        for _ in range(count):
            if child:
                todo.append(("node", r.u32(pos)))
                pos += 4
            rec, pos = _record(r, pos)
            todo.append(("rec", rec))
        if child:
            todo.append(("node", child))
        stack.extend(reversed(todo))
    return names


def scan_dsstore(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    for e in entries:
        if e.kind != "file" or not e.allocated or not e.path.endswith("/.DS_Store"):
            continue
        folder = e.path[: -len("/.DS_Store")] or "/"
        try:
            names = parse(fs.read(e.path, 0, min(e.size, MAX_FILE + 1)))
        except (OSError, DsStoreError) as exc:
            errors.append(f"{e.path}: {exc}")
            continue
        for name in names:
            if name in (".", "") or "/" in name:
                continue
            try:
                fs.stat(folder.rstrip("/") + "/" + name)
                present = True
            except (OSError, ValueError):
                present = False
            yield Artifact(MODULE, "dsstore_entry", e.path, e.mtime_ns,
                           {"folder": folder, "name": name, "present": present,
                            "severity": "info"})
