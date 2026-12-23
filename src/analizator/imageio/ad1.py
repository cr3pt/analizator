"""Internal AD1 v4 reader for plain segments in physical order. Caller owns the Blob.

Offsets are relative to the logical image. Names are labels only, including
drive names and alternate streams. No path resolution or integrity verdict.
Layout: pcbje/pyad1, documentation/AccessData Format (AD1).asciidoc.
"""

import hashlib
import struct
import zlib
from dataclasses import dataclass

from .blob import Blob

_MARGIN = 512
_CHUNK = 65536
_MAX_READ = 4 << 20
_NODE = struct.Struct("<5QII")
_FOOTER_BLOCK = struct.Struct("<8sII")
_METADATA = struct.Struct("<QIII")
_FTK_META_LIMIT = 128 << 20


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
        if len(segment) != 44 or segment[:16] != b"ADSEGMENTEDFILE\0":
            raise ValueError("AD1: invalid segment signature")
        number, count, stride, margin = struct.unpack_from("<IIQI", segment, 24)
        if number != 1 or margin != _MARGIN or not 1 <= count <= 128:
            raise ValueError("AD1: invalid segment set")
        self._payload = blob.size - _MARGIN
        self._logical_size = blob.size - count * _MARGIN
        if count > 1:
            last = blob.size - (count - 1) * stride
            if not _MARGIN < last <= stride:
                raise ValueError("AD1: incomplete segment set")
            self._payload = stride - _MARGIN
            for index in range(1, count):
                expected = segment[:24] + struct.pack("<I", index + 1) + segment[28:]
                if blob.pread(44, index * stride) != expected:
                    raise ValueError("AD1: inconsistent segment header")
        header = self._get(0, 92)
        version, chunk, metadata, root, length = struct.unpack_from("<I4xIQQI", header, 16)
        if (
            header[:16] != b"ADLOGICALIMAGE\0\0"
            or version != 4
            or chunk != _CHUNK
            or (metadata == 0 and root != 92 + length)
            or (metadata != 0 and metadata != 92 + length)
        ):
            raise ValueError("AD1: unsupported logical header")
        if metadata:
            # Single-source FTK images may place a source-path record before the root.
            size = struct.unpack_from("<I", self._get(metadata, 20), 16)[0]
            if root != metadata + 20 + size:
                raise ValueError("AD1: inconsistent source record")
        footer = struct.unpack_from("<Q", header, 76)[0]
        if footer and footer + 56 > self._logical_size:
            raise ValueError("AD1: truncated image footer")
        self._root = root
        self._footers = struct.unpack_from("<Q8xQ", header, 60)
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
                    or not table_end < end <= self._logical_size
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
        if pos < 0 or pos + n > self._logical_size:
            raise ValueError("AD1: offset outside image")
        data = bytearray()
        while n:
            index, within = divmod(pos, self._payload)
            take = min(n, self._payload - within)
            block = self._blob.pread(take, pos + (index + 1) * _MARGIN)
            if len(block) != take:
                raise ValueError("AD1: truncated segment")
            data.extend(block)
            pos += take
            n -= take
        return bytes(data)

    @property
    def items(self) -> tuple[Item, ...]:
        return tuple(self._items.values())

    def _ftk_footer_start(self) -> int:
        first, second = self._footers
        if not self._root < first < second < self._logical_size:
            raise ValueError("AD1: FTK logical verification needs both footer blocks")
        for offset, stop, tag in (
            (first, second, b"ATTRGUID"), (second, self._logical_size, b"LOCSGUID"),
        ):
            label, reserved, entries = _FOOTER_BLOCK.unpack(self._get(offset, _FOOTER_BLOCK.size))
            if label != tag or reserved or offset + _FOOTER_BLOCK.size + 20 * entries != stop:
                raise ValueError("AD1: invalid FTK footer")
        return first

    def ftk_logical_digests(self) -> tuple[str, str]:
        """Legacy FTK image comparison; not a digest of the physical segment files.

        Layout and ordering cross-checked against the documented ewfprobe AD1
        format and its public FTK Imager 4.7.3.61 fixtures.
        """
        footer = self._ftk_footer_start()
        image_md5 = hashlib.md5(usedforsecurity=False)
        image_sha1 = hashlib.sha1(usedforsecurity=False)
        content_md5 = hashlib.md5(usedforsecurity=False)
        content_sha1 = hashlib.sha1(usedforsecurity=False)
        budget = _FTK_META_LIMIT

        def add_span(start: int, stop: int) -> None:
            nonlocal budget
            if not 0 <= start <= stop <= self._logical_size or stop - start > budget:
                raise ValueError("AD1: FTK metadata exceeds its bounds")
            budget -= stop - start
            for offset in range(start, stop, _CHUNK):
                data = self._get(offset, min(_CHUNK, stop - offset))
                image_md5.update(data)
                image_sha1.update(data)

        add_span(0, self._root)
        add_span(footer, self._logical_size)
        seen: set[int] = set()
        for item in sorted(self._items.values(), key=lambda entry: entry.key):
            name_bytes = len(item.name.encode("utf-8"))
            end_of_header = item.key + _NODE.size + name_bytes + 8
            if not end_of_header <= item.end < footer:
                raise ValueError("AD1: invalid FTK item span")
            add_span(item.key, end_of_header)

            record = item.end
            while record:
                if (record < item.end or record > footer - _METADATA.size
                        or record in seen or len(seen) >= 500_000):
                    raise ValueError("AD1: invalid FTK metadata chain")
                seen.add(record)
                following, _, _, length = _METADATA.unpack(self._get(record, _METADATA.size))
                stop = record + _METADATA.size + length
                if stop > footer or (following and following < stop):
                    raise ValueError("AD1: invalid FTK metadata span")
                add_span(record, stop)
                record = following
            # Some FTK source folders have a payload included in the logical digest.
            for offset in range(0, item.size, _CHUNK):
                data = self._read_item_bytes(item, offset, min(_CHUNK, item.size - offset))
                content_md5.update(data)
                content_sha1.update(data)
        image_md5.update(content_md5.digest())
        image_sha1.update(content_sha1.digest())
        return image_md5.hexdigest(), image_sha1.hexdigest()

    def read_at(self, key: int, offset: int, size: int) -> bytes:
        if offset < 0 or not 0 <= size <= _MAX_READ:
            raise ValueError("AD1: invalid read range")
        item = self._items[key]
        if item.kind == 5:
            raise IsADirectoryError(item.name)
        return self._read_item_bytes(item, offset, size)

    def _read_item_bytes(self, item: Item, offset: int, size: int) -> bytes:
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
