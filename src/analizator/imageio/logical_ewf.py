"""Read-only logical EWF entries via libewf (not a virtual disk).

The pinned Python binding does not expose libewf's entry-type flag. Keep the
tree separate from content availability: a node with children may carry data,
and LX01 may carry folder metadata which the binding cannot return as a stream.
"""
from collections.abc import Iterator, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from typing import Any

from analizator.imageio.blob import Blob
from analizator.imageio.ewf import LOGICAL, BlobFile, _terminal_section, load_pyewf
from analizator.ipc.messages import MAX_ID

MAX_DEPTH = 64
MAX_ENTRIES = 100_000
MAX_NAME = 4096
MAX_NAMES = 16 << 20
MAX_RANGE = 512 << 10


@dataclass(frozen=True, slots=True)
class Entry:
    index: tuple[int, ...]
    name: str
    children: int
    size: int
    storage: str


def _name(item: Any) -> str:
    name = item.get_name()
    if type(name) is not str or not name or "\0" in name or len(name.encode("utf-8")) > MAX_NAME:
        raise ValueError("invalid logical EWF label")
    return name


def _data(item: Any, length: int, offset: int) -> bytes:
    data = item.read_buffer_at_offset(length, offset)
    if type(data) is not bytes or len(data) != length:
        raise OSError("short logical EWF read")
    return data


def _digest(item: Any, key: str) -> str | None:
    try:
        stored = getattr(item, "get_hash_value_" + key)()
    except OSError:
        return None  # The binding reports unavailable hashes as errors.
    n = 32 if key == "md5" else 40
    if stored is not None and (type(stored) is not str or len(stored) != n
                               or any(c not in "0123456789ABCDEFabcdef" for c in stored)):
        raise ValueError("invalid logical EWF digest metadata")
    return stored.lower() if stored else None


@contextmanager
def open_logical(blobs: Sequence[Blob]) -> Iterator[Any]:
    if not blobs:
        raise ValueError("missing logical EWF set")
    magic = blobs[0].pread(8, 0)
    if magic not in LOGICAL:
        raise ValueError("not a logical EWF set")
    fmt = "lx01" if magic == LOGICAL[1] else "l01"
    header_len = 32 if fmt == "lx01" else 13
    start, stop = (12, 16) if fmt == "lx01" else (9, 11)
    first = blobs[0].pread(header_len, 0)
    for i, blob in enumerate(blobs, 1):
        header = blob.pread(header_len, 0)
        if (len(header) != header_len or header[:8] != magic or int.from_bytes(header[start:stop], "little") != i
                or (fmt == "lx01" and header[16:32] != first[16:32])):
            raise ValueError("inconsistent logical EWF segments")
        end = _terminal_section(blob, fmt)
        if end != ("done" if i == len(blobs) else "next"):
            raise ValueError("missing or invalid logical EWF terminal marker")
    handle = load_pyewf().handle()
    try:
        handle.open_file_objects([BlobFile(b) for b in blobs])
        root = handle.get_root_file_entry()
        if root is None:
            raise OSError("logical EWF tree unavailable")
        yield root
        # The C binding keeps the handle alive through its child objects.
        del root
    finally:
        with suppress(OSError):
            handle.close()


def walk(root: Any) -> Iterator[tuple[Entry, Any]]:
    """Depth-first descriptors; position IDs cannot resolve a host path."""
    stack = [(root, (), 0)]
    count, name_bytes = 0, 0
    while stack:
        parent, path, next_child = stack.pop()
        children = parent.get_number_of_sub_file_entries()
        if type(children) is not int or not 0 <= children <= MAX_ENTRIES:
            raise ValueError("invalid logical EWF child count")
        if next_child >= children:
            continue
        if count >= MAX_ENTRIES or len(path) >= MAX_DEPTH:
            raise ValueError("logical EWF tree limit exceeded")
        stack.append((parent, path, next_child + 1))
        item = parent.get_sub_file_entry(next_child)
        index = (*path, next_child)
        name = _name(item)
        name_bytes += len(name.encode("utf-8"))
        count += 1
        if name_bytes > MAX_NAMES:
            raise ValueError("logical EWF label budget exceeded")
        entry = describe(item, index, name)
        yield entry, item
        if entry.children:
            stack.append((item, index, 0))


def describe(item: Any, index: tuple[int, ...], name: str | None = None) -> Entry:
    name = _name(item) if name is None else name
    size, children = item.get_size(), item.get_number_of_sub_file_entries()
    if (type(size) is not int or not 0 <= size <= MAX_ID or type(children) is not int
            or not 0 <= children <= MAX_ENTRIES):
        raise ValueError("invalid logical EWF entry size")
    if size:
        try:
            _data(item, 1, 0)
        except OSError:
            storage = "unavailable"
        else:
            storage = "stream"
    else:
        storage = "empty_stream" if not children and (_digest(item, "md5") or _digest(item, "sha1")) else "no_stream"
    return Entry(index, name, children, size, storage)


def locate(root: Any, index: tuple[int, ...]) -> Any:
    if not 1 <= len(index) <= MAX_DEPTH or any(type(i) is not int or not 0 <= i < MAX_ENTRIES for i in index):
        raise ValueError("invalid logical EWF entry ID")
    for pos in index:
        if pos >= root.get_number_of_sub_file_entries():
            raise KeyError("logical EWF entry does not exist")
        root = root.get_sub_file_entry(pos)
    return root


def read(item: Any, offset: int, length: int) -> bytes:
    if (type(offset) is not int or not 0 <= offset <= MAX_ID or type(length) is not int
            or not 0 <= length <= MAX_RANGE):
        raise ValueError("invalid logical EWF range")
    size = item.get_size()
    if not 0 <= size <= MAX_ID:
        raise ValueError("invalid logical EWF size")
    take = min(length, max(0, size - offset))
    return _data(item, take, offset) if take else b""
