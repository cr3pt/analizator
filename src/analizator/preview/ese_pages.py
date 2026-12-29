# FILE: src/analizator/preview/ese_pages.py
"""ESE (JET Blue) database pages (T-051c): file header, page tags, B+-tree walk to leaf entries.

Pure Python over a random-access Source, page by page (no whole-file copy). Hostile files:
every offset is checked, tree walks keep a visited set per tree.
"""
import struct
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

SIGNATURE = b"\xef\xcd\xab\x89"
EXTENDED_REVISION = 0x11
FLAG_ROOT, FLAG_LEAF, FLAG_PARENT, FLAG_EMPTY = 0x01, 0x02, 0x04, 0x08
FLAG_SPACE, FLAG_INDEX, FLAG_LONG_VALUE = 0x20, 0x40, 0x80
TAG_DEFUNCT, TAG_COMMON_KEY = 0x02, 0x04


class EseError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class Header:
    version: int
    revision: int
    page_size: int
    state: int
    pages: int

    @property
    def big(self) -> bool:
        return self.revision >= EXTENDED_REVISION and self.page_size >= 16384


@dataclass(frozen=True, slots=True)
class Entry:
    key: bytes
    data: bytes
    flags: int


def read_header(src: Any) -> Header:
    raw = src.read(0, 668)
    if len(raw) < 668 or raw[4:8] != SIGNATURE:
        raise EseError("not an ESE database (signature)")
    version, = struct.unpack_from("<I", raw, 8)
    state, = struct.unpack_from("<I", raw, 52)
    revision, page_size = struct.unpack_from("<II", raw, 232)
    if page_size not in (2048, 4096, 8192, 16384, 32768):
        raise EseError(f"unsupported page size {page_size}")
    if version == 0x620 and revision < 9:
        raise EseError(f"ESE format revision {revision} (before Windows XP SP3) is not supported")
    return Header(version, revision, page_size, state, max(0, src.size // page_size - 1))


class Pages:
    def __init__(self, src: Any, header: Header) -> None:
        self.src, self.h = src, header
        self.hsize = 80 if header.big else 40
        self.read_pages = 0
        self.warnings: set[str] = set()

    def raw(self, pgno: int) -> bytes:
        if not 1 <= pgno <= self.h.pages:
            raise EseError(f"page {pgno} outside the file")
        self.read_pages += 1
        data = self.src.read((pgno + 1) * self.h.page_size, self.h.page_size)
        if len(data) != self.h.page_size:
            raise EseError(f"page {pgno} is truncated")
        return data

    def values(self, page: bytes) -> tuple[int, list[tuple[bytes, int]]]:
        """(page flags, [(value bytes, tag flags)]) for every page tag."""
        flags, = struct.unpack_from("<I", page, 36)
        count = struct.unpack_from("<H", page, 34)[0] & 0x0FFF
        ps, out = self.h.page_size, []
        for i in range(min(count, (ps - self.hsize) // 4)):
            size, offset = struct.unpack_from("<HH", page, ps - 4 * (i + 1))
            if self.h.big:
                off, size, tflags = offset & 0x7FFF, size & 0x7FFF, 0
            else:
                off, size, tflags = offset & 0x1FFF, size & 0x1FFF, offset >> 13
            start = self.hsize + off
            if start + size > ps - 4 * count:
                continue  # value overlaps the tag array: damaged tag
            value = page[start:start + size]
            if self.h.big and size >= 2:
                tflags = value[1] >> 5
                value = value[:1] + bytes([value[1] & 0x1F]) + value[2:]
            out.append((value, tflags))
        return flags, out

    @staticmethod
    def entry(value: bytes, tflags: int, common: bytes) -> Entry | None:
        pos, prefix = 0, b""
        if tflags & TAG_COMMON_KEY:
            if len(value) < 2:
                return None
            n, = struct.unpack_from("<H", value, 0)
            prefix, pos = common[:n], 2
        if len(value) < pos + 2:
            return None
        n, = struct.unpack_from("<H", value, pos)
        if pos + 2 + n > len(value):
            return None
        return Entry(prefix + value[pos + 2:pos + 2 + n], value[pos + 2 + n:], tflags)

    def leaf_entries(self, root: int, defunct: bool = False) -> Iterator[Entry]:
        """Leaf entries of the B+-tree rooted at page `root`, left to right."""
        for _, entries in self.leaf_pages(root, defunct):
            yield from entries

    def page_entries(self, pgno: int) -> tuple[int, list[Entry]]:
        flags, vals = self.values(self.raw(pgno))
        if not vals:
            return flags, []
        common = b"" if flags & FLAG_ROOT else vals[0][0]
        return flags, [e for v, f in vals[1:] if (e := self.entry(v, f, common)) is not None]

    def leaf_pages(self, root: int, defunct: bool = False) -> Iterator[tuple[int, list[Entry]]]:
        stack, seen = [root], set[int]()
        while stack:
            pgno = stack.pop()
            if pgno in seen:
                continue
            seen.add(pgno)
            flags, entries = self.page_entries(pgno)
            if flags & FLAG_LEAF:
                yield pgno, entries if defunct else [e for e in entries if not e.flags & TAG_DEFUNCT]
            else:
                children = [struct.unpack_from("<I", e.data, len(e.data) - 4)[0] for e in entries if len(e.data) >= 4]
                stack.extend(reversed(children))
