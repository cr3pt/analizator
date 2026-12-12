# FILE: src/analizator/artifacts/macos_spotlight_format.py
"""Spotlight store.db reader (T-029b): metadata items (kMDItem*) of the indexed volume.

Layout per libyal/dtformats "Apple Spotlight store database file format" and its reference
parser (Apache-2.0): "8tsd" header, map pages ("dbm2") listing record pages, property tables
("dbp2") with attribute types (0x11), values (0x21) and lists/localized strings (0x81), record
pages (0x09) compressed with zlib or Apple LZ4 ("bv41" streams). A table whose block number is 0
lives in a dbStr-N.map file beside the store (macos_spotlight_maps, T-029c). Hostile input: bounded loops,
sizes and decompression; any inconsistency raises SpotlightError.
"""
import struct
import zlib
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any

from analizator.artifacts.lz4block import LZ4Error, decompress_stream

BLOCK = 0x1000
MAX_PAGE = 16 << 20
MAX_PAGES = 1_000_000
MAX_TABLE_PAGES = 100_000


class SpotlightError(ValueError):
    pass


@dataclass(slots=True)
class Item:
    identifier: int
    flags: int
    item_identifier: int
    parent_identifier: int
    last_updated_us: int
    attrs: dict[str, Any] = field(default_factory=dict)


def varint(d: bytes, pos: int) -> tuple[int, int]:
    """Spotlight variable-size integer: leading 1-bits of the first byte = extra bytes (big-endian)."""
    if pos >= len(d):
        raise SpotlightError("truncated integer")
    b = d[pos]
    n = 0
    for mask in (0x80, 0xC0, 0xE0, 0xF0, 0xF8, 0xFC, 0xFE, 0xFF):
        if b & mask != mask:
            break
        n += 1
    v = 0 if n > 4 else (b & (0xFF >> (n + 1)) if n else b)
    if pos + 1 + n > len(d):
        raise SpotlightError("truncated integer")
    for i in range(n):
        v = (v << 8) | d[pos + 1 + i]
    return v, pos + 1 + n


def cstr(d: bytes, pos: int, end: int) -> tuple[str, int]:
    z = d.find(b"\0", pos, end)
    if z < 0:
        raise SpotlightError("unterminated string")
    return d[pos:z].decode("utf-8", "replace"), z + 1


class Store:
    def __init__(self, data: bytes, maps: Callable[[int], tuple[bytes, bytes, bytes]] | None = None) -> None:
        """maps(n) returns the header, offsets and data of dbStr-n.map (needed when a block number is 0)."""
        from analizator.artifacts import macos_spotlight_maps as dbstr

        if len(data) < 68 or data[:4] != b"8tsd":
            raise SpotlightError("not a Spotlight store (8tsd)")
        self.d = data
        (self.map_offset, self.map_size, self.page_size, tb, vb, _, lb, sb) = struct.unpack_from("<8I", data, 36)
        if 0 in (tb, vb, lb, sb) and maps is None:
            raise SpotlightError("store keeps its tables in dbStr-*.map files (none given)")
        self.types: dict[int, tuple[int, int, str]] = {}  # index -> (value type, property type, key)
        self.values: dict[int, str] = {}
        self.lists: dict[int, list[int]] = {}
        self.strings: dict[int, list[int]] = {}
        tables: tuple[tuple[int, int, dict[int, Any], Any, Any], ...] = (
            (tb, 1, self.types, self._types, dbstr.types), (vb, 2, self.values, self._values, dbstr.values),
            (lb, 4, self.lists, lambda p, e: self._indexes(p, e, self.lists), dbstr.indexes),
            (sb, 5, self.strings, lambda p, e: self._indexes(p, e, self.strings), dbstr.indexes))
        for block, n, table, reader, load in tables:
            if block:
                self._table(block, reader)
            elif maps is not None:
                table.update(load(maps(n)))

    def _page(self, off: int, kinds: tuple[int, ...]) -> tuple[int, bytes]:
        """(table type, page data after the 20-byte header), decompressed if needed."""
        if off < 0 or off + 20 > len(self.d) or self.d[off:off + 4] != b"2pbd":
            raise SpotlightError(f"no property page at {off}")
        size, used, ptype, raw_size = struct.unpack_from("<4I", self.d, off + 4)
        if ptype not in kinds or not 20 <= used <= size <= MAX_PAGE or off + size > len(self.d):
            raise SpotlightError(f"bad property page at {off}")
        body = self.d[off + 20:off + size]
        if raw_size:
            body = self._decompress(body, ptype, raw_size)
            used = raw_size
        return ptype, body[:used - 20]

    @staticmethod
    def _decompress(body: bytes, ptype: int, raw_size: int) -> bytes:
        if raw_size > MAX_PAGE:
            raise SpotlightError("page too large")
        try:
            if ptype & 0x1000 and body[:4] in (b"bv41", b"bv4-"):
                return decompress_stream(body, raw_size)
            if body[:1] == b"\x78":
                d = zlib.decompressobj()
                return d.decompress(body, raw_size)
        except (LZ4Error, zlib.error) as exc:
            raise SpotlightError(f"page decompression: {exc}") from exc
        raise SpotlightError("unsupported page compression")

    def _table(self, block: int, reader: Any) -> None:
        seen: set[int] = set()
        while block and len(seen) < MAX_TABLE_PAGES:
            if block in seen:
                raise SpotlightError("loop in property table pages")
            seen.add(block)
            _, page = self._page(block * BLOCK, (0x11, 0x21, 0x41, 0x81))
            if len(page) < 12:
                raise SpotlightError("short property page")
            reader(page, len(page))
            block = struct.unpack_from("<I", page, 0)[0]

    def _types(self, p: bytes, end: int) -> None:
        pos = 12
        while pos + 6 <= end:
            idx, vtype, ptype = struct.unpack_from("<IBB", p, pos)
            key, pos = cstr(p, pos + 6, end)
            self.types[idx] = (vtype, ptype, key)

    def _values(self, p: bytes, end: int) -> None:
        pos = 12
        while pos + 4 <= end:
            idx = struct.unpack_from("<I", p, pos)[0]
            self.values[idx], pos = cstr(p, pos + 4, end)

    @staticmethod
    def _indexes(p: bytes, end: int, out: dict[int, list[int]]) -> None:
        pos = 12
        while pos + 4 <= end:
            idx = struct.unpack_from("<I", p, pos)[0]
            size, pos = varint(p, pos + 4)
            pad = size % 4
            pos, size = pos + pad, size - pad
            if size < 0 or pos + size > end:
                raise SpotlightError("index list outside its page")
            out[idx] = list(struct.unpack_from(f"<{size // 4}I", p, pos))
            pos += size

    def record_pages(self) -> Iterator[int]:
        pos, end = self.map_offset, self.map_offset + self.map_size
        count = 0
        while pos + 20 <= min(end, len(self.d)):
            if self.d[pos:pos + 4] not in (b"2mbd", b"1mbd", b"1mdb"):
                raise SpotlightError(f"no map page at {pos}")
            size, n = struct.unpack_from("<II", self.d, pos + 4)
            if size < 20 or n > (size - 20) // 16:
                raise SpotlightError("bad map page")
            for i in range(n):
                count += 1
                if count > MAX_PAGES:
                    raise SpotlightError("too many record pages")
                yield struct.unpack_from("<I", self.d, pos + 20 + 16 * i + 8)[0] * BLOCK
            pos += size

    def items(self, errors: list[str]) -> Iterator[Item]:
        for off in self.record_pages():
            try:
                _, page = self._page(off, (0x09, 0x1009, 0x4009, 0x5009))
            except SpotlightError as exc:
                errors.append(str(exc))
                continue
            pos = 0
            while pos + 4 <= len(page):
                size = struct.unpack_from("<I", page, pos)[0]
                end = pos + 4 + size
                if size == 0 or end > len(page):
                    break
                try:
                    yield self._record(page[pos + 4:end])
                except SpotlightError as exc:
                    errors.append(f"record at page {off:#x}+{pos}: {exc}")
                pos = end

    def _record(self, r: bytes) -> Item:
        ident, pos = varint(r, 0)
        if pos >= len(r):
            raise SpotlightError("short record")
        flags = r[pos]
        item_id, pos = varint(r, pos + 1)
        parent, pos = varint(r, pos)
        updated, pos = varint(r, pos)
        item = Item(ident, flags, item_id, parent, updated)
        tidx = 0
        while pos < len(r):
            rel, pos = varint(r, pos)
            tidx += rel
            t = self.types.get(tidx)
            if t is None:
                raise SpotlightError(f"unknown attribute type {tidx}")
            vtype, ptype, key = t
            item.attrs[key], pos = decode_value(self, vtype, ptype, key, r, pos)
        return item


def _array(fmt: str, size: int, r: bytes, pos: int, multi: bool) -> tuple[Any, int]:
    if multi:
        n, pos = varint(r, pos)
    else:
        n = size
    if n % size or pos + n > len(r):
        raise SpotlightError("value outside record")
    vals = list(struct.unpack_from(f"<{n // size}{fmt}", r, pos))
    return (vals if multi else vals[0]), pos + n


def decode_value(st: Store, vtype: int, ptype: int, key: str, r: bytes, pos: int) -> tuple[Any, int]:
    multi = bool(ptype & 0x02)
    if key == "kMDStoreAccumulatedSizes":
        return r[pos:], len(r)
    if vtype in (0x00, 0x02, 0x06) or (vtype == 0x07 and not multi):
        return varint(r, pos)
    if vtype == 0x07:
        n, pos = varint(r, pos)
        end, out = pos + n, []
        if end > len(r):
            raise SpotlightError("value outside record")
        while pos < end:
            v, pos = varint(r[:end], pos)
            out.append(v)
        return out, end
    if vtype == 0x08:
        return _array("B", 1, r, pos, multi)
    if vtype == 0x09:
        return _array("f", 4, r, pos, multi)
    if vtype in (0x0A, 0x0C):
        return _array("d", 8, r, pos, multi)
    if vtype in (0x0B, 0x0E):
        n, pos = varint(r, pos)
        if pos + n > len(r):
            raise SpotlightError("value outside record")
        raw = r[pos:pos + n]
        if vtype == 0x0E:
            return raw, pos + n
        strings = [x.decode("utf-8", "replace").split("\x16\x02")[0] for x in raw.split(b"\0")[:-1] or [raw]]
        return (strings if ptype & 0x03 == 0x02 else (strings[0] if strings else "")), pos + n
    if vtype == 0x0F:
        idx, pos = varint(r, pos)
        if ptype & 0x03 == 0x03:
            vals = st.strings.get(idx, [])
            return (st.values.get(vals[0], "").split("\x16\x02")[0] if vals else None), pos
        if ptype & 0x03 == 0x02:
            return [st.values.get(i, "") for i in st.lists.get(idx, [])], pos
        return st.values.get(idx), pos
    raise SpotlightError(f"unsupported value type {vtype:#x} for {key}")
