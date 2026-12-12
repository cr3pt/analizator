# FILE: src/analizator/artifacts/macos_spotlight_maps.py
"""Spotlight dbStr-N.map files (T-029c): property tables kept beside store.db (macOS 10.15+).

Per libyal/dtformats "Apple Spotlight store database file format" and its reference parser
(Apache-2.0), checked on a store written by macOS 27: N = 1 attribute types, 2 attribute values,
3 unknown (0x41), 4 lists, 5 localized strings. dbStr-N.map.header ("\\0PataD\\0\\0") gives the
used size of .data (offset 20) and the number of .offsets entries (28); offsets[i] points to the
value of table index i in .data (index 0 is a dummy, offset 0 = unused slot). Each value starts
with its size as a Spotlight varint. Hostile input: every count, offset and size is bounded.
"""
import struct
from collections.abc import Callable, Iterator

from analizator.artifacts.macos_spotlight_format import SpotlightError, cstr, varint

SIGNATURE = b"\0PataD\0\0"
MAX_ENTRIES = 50_000_000
MapFiles = tuple[bytes, bytes, bytes]  # header, offsets, data
MapLoader = Callable[[int], MapFiles]


def entries(files: MapFiles) -> Iterator[tuple[int, bytes]]:
    """(table index, value bytes after the size varint) for every used slot."""
    header, offsets, data = files
    if len(header) < 32 or header[:8] != SIGNATURE:
        raise SpotlightError("not a dbStr map header")
    size, count = struct.unpack_from("<I", header, 20)[0], struct.unpack_from("<I", header, 28)[0]
    if size > len(data) or count > MAX_ENTRIES or count * 4 > len(offsets):
        raise SpotlightError("dbStr map header does not match its files")
    for idx, off in enumerate(struct.unpack_from(f"<{count}I", offsets, 0)):
        if idx == 0 or off == 0:
            continue
        if off >= size:
            raise SpotlightError(f"dbStr map value {idx} outside the data")
        n, pos = varint(data, off)
        if pos + n > size:
            raise SpotlightError(f"dbStr map value {idx} outside the data")
        yield idx, data[pos:pos + n]


def types(files: MapFiles) -> dict[int, tuple[int, int, str]]:
    out = {}
    for idx, v in entries(files):
        if len(v) < 3:
            raise SpotlightError(f"short attribute type {idx}")
        out[idx] = (v[0], v[1], cstr(v, 2, len(v))[0])
    return out


def values(files: MapFiles) -> dict[int, str]:
    return {idx: cstr(v, 0, len(v))[0] for idx, v in entries(files)}


def indexes(files: MapFiles) -> dict[int, list[int]]:
    out = {}
    for idx, v in entries(files):
        size, pos = varint(v, 0)
        pad = size % 4
        pos, size = pos + pad, size - pad
        if size < 0 or pos + size > len(v):
            raise SpotlightError(f"index list {idx} outside its value")
        out[idx] = list(struct.unpack_from(f"<{size // 4}I", v, pos))
    return out
