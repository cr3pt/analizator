"""Internal AD1 v4 reader for a single plain segment. Caller owns the Blob.

Offsets are relative to the logical image. Names are labels only, including
drive names and alternate streams. No path resolution or integrity verdict.
Layout: pcbje/pyad1, documentation/AccessData Format (AD1).asciidoc.
"""

import struct
import zlib
from dataclasses import dataclass

from .blob import Blob

_MARGIN = 512
_CHUNK = 65536
_MAX_READ = 4 << 20
_NODE = struct.Struct("<5QII")


@dataclass(frozen=True, slots=True)
class Item:
    key: int
    parent: int
    name: str
    kind: int
    size: int
    start: int
    end: int


class AD1:
    def __init__(self, blob: Blob):
        self._blob = blob
        segment = blob.pread(44, 0)
        if (
            len(segment) != 44
            or segment[:16] != b"ADSEGMENTEDFILE\0"
            or struct.unpack_from("<II8xI", segment, 24) != (1, 1, _MARGIN)
        ):
            raise ValueError("AD1: expected a single segment")
        header = self._get(0, 92)
        version, chunk, root, length = struct.unpack_from("<I4xI8xQI", header, 16)
        if (
            header[:16] != b"ADLOGICALIMAGE\0\0"
            or version != 4
            or chunk != _CHUNK
            or root != 92 + length
        ):
            raise ValueError("AD1: unsupported logical header")
        self._items: dict[int, Item] = {}
        pending = [(root, 0)]
        budget = 16 << 20
        while pending:
            key, parent = pending.pop()
            if key < root or key in self._items or len(self._items) >= 100_000:
                raise ValueError("AD1: invalid tree or item limit exceeded")
            sibling, child, end, start, size, kind, n = _NODE.unpack(self._get(key, 48))
            budget -= n
            if not 0 < n <= 4096 or budget < 0:
                raise ValueError("AD1: name limit exceeded")
            label = self._get(key + 48, n + 8)
            if int.from_bytes(label[n:], "little") != parent:
                raise ValueError("AD1: inconsistent parent")
            if size:
                count = (size + _CHUNK - 1) // _CHUNK
                table_end = start + 8 * (count + 2)
                if (
                    start != key + 56 + n
                    or not table_end < end <= blob.size - _MARGIN
                    or struct.unpack("<QQ", self._get(start, 16)) != (count, table_end)
                    or int.from_bytes(self._get(table_end - 8, 8), "little") != end
                ):
                    raise ValueError("AD1: invalid chunk table")
            elif start or end != key + 56 + n:
                raise ValueError("AD1: inconsistent empty item")
            self._items[key] = Item(key, parent, label[:n].decode(), kind, size, start, end)
            if sibling:
                pending.append((sibling, parent))
            if child:
                pending.append((child, key))

    def _get(self, pos: int, n: int) -> bytes:
        if pos < 0 or pos + n > self._blob.size - _MARGIN:
            raise ValueError("AD1: offset outside segment")
        data = self._blob.pread(n, pos + _MARGIN)
        if len(data) != n:
            raise ValueError("AD1: truncated segment")
        return data

    @property
    def items(self) -> tuple[Item, ...]:
        return tuple(self._items.values())

    def read_at(self, key: int, offset: int, size: int) -> bytes:
        if offset < 0 or not 0 <= size <= _MAX_READ:
            raise ValueError("AD1: invalid read range")
        item = self._items[key]
        if item.kind == 5:
            raise IsADirectoryError(item.name)
        stop = min(offset + size, item.size)
        result = bytearray()
        while offset < stop:
            index, within = divmod(offset, _CHUNK)
            a, b = struct.unpack("<QQ", self._get(item.start + 8 * (index + 1), 16))
            count = (item.size + _CHUNK - 1) // _CHUNK
            if not item.start + 8 * (count + 2) <= a < b <= item.end or b - a > 2 * _CHUNK:
                raise ValueError("AD1: invalid chunk bounds")
            expected = min(_CHUNK, item.size - index * _CHUNK)
            decoder = zlib.decompressobj()
            try:
                raw = decoder.decompress(self._get(a, b - a), expected + 1)
            except zlib.error as exc:
                raise ValueError("AD1: corrupt chunk") from exc
            if len(raw) != expected or not decoder.eof or decoder.unused_data:
                raise ValueError("AD1: inconsistent zlib stream")
            take = min(stop - offset, expected - within)
            result.extend(raw[within : within + take])
            offset += take
        return bytes(result)
