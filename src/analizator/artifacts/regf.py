"""Read allocated REGF keys and values from a random-access source in the worker."""
from collections.abc import Iterator
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from analizator.native_core import kernel
from analizator.timeutil import from_filetime

_reg_index = kernel("reg_index")


MAX_DATA = 16 << 20


def num(data: bytes, pos: int, length: int = 4) -> int:
    if pos + length > len(data):
        raise ValueError("truncated registry field")
    return int.from_bytes(data[pos:pos + length], "little")


def timestamp(raw: int) -> int | None:
    ns = from_filetime(raw)
    return ns if raw and -(1 << 63) <= ns < 1 << 63 else None


@dataclass(slots=True)
class Key:
    path: str
    time: int | None
    offset: int
    values: int
    count: int


class Hive:
    def __init__(self, src: Any):
        self.src = src
        header = src.read(0, 4096)
        if len(header) != 4096 or header[:4] != b"regf":
            raise ValueError("invalid REGF header")
        self.dirty = num(header, 4) != num(header, 8)
        self.root = num(header, 36)

        @lru_cache(maxsize=64)
        def block(i: int) -> bytes:
            offset = i * 65536
            return src.read(offset, min(65536, src.size - offset))

        self.block = block
        self.limit = min(src.size, 4096 + num(header, 40))
        self.remaining = 5_000_000
        self.budget = min(2 << 30, src.size * 6)

    def _read(self, pos: int, n: int) -> bytes:
        page, offset = divmod(pos, 65536)
        if offset + n <= 65536:
            return self.block(page)[offset:offset + n]
        return self.src.read(pos, n)

    def cell(self, ref: int, cap: int = MAX_DATA) -> bytes:
        pos = 4096 + ref
        self.remaining -= 1
        if self.remaining < 0 or ref % 8 or pos + 8 > self.limit:
            raise ValueError("invalid REGF offset or cell limit")
        raw = self._read(pos, 4)
        length = -int.from_bytes(raw, "little", signed=True)
        if length < 8 or length % 8 or pos + length > self.limit:
            raise ValueError("free or invalid registry cell")
        n = min(cap, length - 4)
        self.budget -= n
        if self.budget < 0:
            raise ValueError("registry read budget exceeded")
        data = self._read(pos + 4, n)
        if len(data) != n:
            raise ValueError("short registry read")
        return data

    def _children(self, ref: int, depth: int = 0) -> Iterator[int]:
        if depth > 4:
            raise ValueError("nested registry index limit")
        index = self.cell(ref, 524292)
        if _reg_index and type(index) is bytes:
            indirect, children, truncated = _reg_index(index)
            for child in children:
                if indirect:
                    yield from self._children(child, depth + 1)
                else:
                    yield child
            if truncated:
                raise ValueError("truncated registry field")
            return
        kind = index[:2]
        if kind not in (b"lh", b"lf", b"li", b"ri"):
            raise ValueError("invalid registry index")
        stride = 8 if kind in (b"lh", b"lf") else 4
        for i in range(num(index, 2, 2)):
            child = num(index, 4 + stride * i)
            if kind == b"ri":
                yield from self._children(child, depth + 1)
            else:
                yield child

    def keys(self) -> Iterator[Key]:
        stack = [(self.root, "", 0)]
        seen: set[int] = set()
        while stack:
            ref, parent, depth = stack.pop()
            if ref in seen or depth > 128 or len(seen) >= 500_000:
                raise ValueError("cycle or registry traversal limit")
            seen.add(ref)
            raw = self.cell(ref, 65536)
            if raw[:2] != b"nk":
                raise ValueError("invalid key record")
            size = num(raw, 72, 2)
            if 76 + size > len(raw):
                raise ValueError("short key name")
            name = raw[76:76 + size].decode("latin1" if raw[2] & 32 else "utf-16-le", "replace")
            path = parent + "\\" + name if parent else name
            if len(path) > 4096:
                raise ValueError("registry path limit")
            yield Key(path, timestamp(num(raw, 4, 8)), ref, num(raw, 40), num(raw, 36))
            count = num(raw, 20)
            if count:
                if count + len(stack) > 500_000:
                    raise ValueError("registry child limit")
                for i, child in enumerate(self._children(num(raw, 28))):
                    if i >= count:
                        raise ValueError("registry child count mismatch")
                    stack.append((child, path, depth + 1))

    def _data(self, raw: bytes) -> bytes:
        length = num(raw, 4)
        if length & 0x80000000:
            n = length & 0x7fffffff
            if n > 4:
                raise ValueError("invalid inline value")
            return raw[8:8 + n]
        if not length:
            return b""
        if length > MAX_DATA:
            raise ValueError("registry value exceeds 16 MiB")
        data = self.cell(num(raw, 8), length)
        if length > 16344 and len(data) < length and data[:2] == b"db":
            count = num(data, 2, 2)
            if count != (length + 16343) // 16344:
                raise ValueError("invalid registry segment count")
            refs = self.cell(num(data, 4), count * 4)
            data = b"".join(self.cell(num(refs, i * 4), min(16344, length - i * 16344))
                            for i in range(count))
        if len(data) != length:
            raise ValueError("short registry value")
        return data

    def values(self, key: Key) -> Iterator[tuple[str, int, bytes]]:
        if not key.count:
            return
        if key.count > 100_000:
            raise ValueError("registry value count limit")
        refs = self.cell(key.values, key.count * 4)
        for i in range(key.count):
            raw = self.cell(num(refs, i * 4), 65536)
            if raw[:2] != b"vk" or len(raw) < 20:
                raise ValueError("invalid value record")
            size = num(raw, 2, 2)
            if size > len(raw) - 20:
                raise ValueError("short value name")
            name = raw[20:20 + size].decode("latin1" if raw[16] & 1 else "utf-16-le", "replace")
            yield name, num(raw, 12), self._data(raw)


def display(kind: int, value: bytes) -> str:
    if kind in (1, 2, 7):
        return value[:8192].decode("utf-16-le", "replace").rstrip("\0").replace("\0", " | ")
    if kind in (4, 5, 11) and len(value) in (4, 8):
        return str(int.from_bytes(value, "big" if kind == 5 else "little"))
    return value[:2048].hex()
