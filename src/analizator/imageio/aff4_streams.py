# FILE: src/analizator/imageio/aff4_streams.py
"""AFF4 streams (T-067): image streams in bevies, maps, symbolic streams; see imageio/aff4.py."""
import bisect
import struct
from collections import OrderedDict
from typing import Any

from analizator.imageio.aff4_codec import CodecError, decompress
from analizator.imageio.aff4_turtle import Literal

AFF4 = "http://aff4.org/Schema#"
MAX_CHUNK = 64 << 20
MAX_MAP = 64 << 20  # bytes of map ranges (2.4 M ranges)
MAX_IDX = 1 << 20
TILE = 1 << 20
SYMBOL_STRINGS = {"UnknownData": b"UNKNOWN", "UnreadableData": b"UNREADABLEDATA"}


class Aff4Error(ValueError):
    pass


def one(props: dict[str, list[object]], name: str) -> object | None:
    v = props.get(AFF4 + name) or []
    return v[0] if v else None


def int_of(props: dict[str, list[object]], name: str, lo: int = 0, hi: int = 1 << 62) -> int:
    v = one(props, name)
    try:
        n = int(v.value if isinstance(v, Literal) else str(v))
    except (TypeError, ValueError) as exc:
        raise Aff4Error(f"AFF4: bad {name}") from exc
    if not lo <= n <= hi:
        raise Aff4Error(f"AFF4: {name} out of range")
    return n


class Symbolic:
    def __init__(self, tile: bytes) -> None:
        self.tile, self.size = tile, 1 << 62

    def read(self, off: int, n: int) -> bytes:
        if len(self.tile) == 1:
            return self.tile * n
        out = bytearray()
        while len(out) < n:
            pos = (off + len(out)) % TILE
            out += self.tile[pos:pos + n - len(out)]
        return bytes(out)


def symbolic(urn: str) -> Symbolic | None:
    for base in (AFF4, "http://afflib.org/2012/SymbolicStream#"):
        if not urn.startswith(base):
            continue
        name = urn[len(base):]
        if name == "Zero":
            return Symbolic(b"\0")
        if name in SYMBOL_STRINGS:
            s = SYMBOL_STRINGS[name]
            return Symbolic(s * (TILE // len(s)) + s[:TILE % len(s)])
        hx = name[len("SymbolicStream"):] if name.startswith("SymbolicStream") else name
        if len(hx) == 2 and all(c in "0123456789abcdefABCDEF" for c in hx):
            return Symbolic(bytes.fromhex(hx))
    return None


class ImageStream:
    def __init__(self, img: Any, urn: str) -> None:
        p = img.graph[urn]
        self.urn, self.img = urn, img
        self.size = int_of(p, "size")
        self.chunk = int_of(p, "chunkSize", 1, MAX_CHUNK)
        self.per_bevy = int_of(p, "chunksInSegment", 1, 1 << 24)
        method = one(p, "compressionMethod")
        self.method = str(method.value if isinstance(method, Literal) else method or AFF4 + "NullCompressor")
        self._index: dict[int, tuple[Any, list[tuple[int, int]]]] = {}
        self._cache: OrderedDict[int, bytes] = OrderedDict()

    def _bevy(self, n: int) -> tuple[Any, list[tuple[int, int]]]:
        got = self._index.get(n)
        if got is None:
            name = f"{self.urn}/{n:08d}"
            data, idx = self.img.members.get(name), self.img.members.get(name + ".index")
            if data is None or idx is None:
                raise Aff4Error(f"AFF4: bevy {n} of {self.urn[:80]} missing")
            raw = idx.read(12 * self.per_bevy)
            got = (data, [struct.unpack_from("<QI", raw, i) for i in range(0, len(raw) - 11, 12)])
            if len(self._index) > 64:
                self._index.clear()
            self._index[n] = got
        return got

    def _chunk(self, i: int) -> bytes:
        data = self._cache.get(i)
        if data is None:
            bevy, index = self._bevy(i // self.per_bevy)
            k = i % self.per_bevy
            if k >= len(index):
                raise Aff4Error(f"AFF4: chunk {i} missing from its bevy index")
            off, length = index[k]
            if length > self.chunk + 1024:
                raise Aff4Error("AFF4: compressed chunk larger than the chunk size")
            try:
                data = decompress(self.method, bevy.read_at(off, length), self.chunk,
                                  min(self.chunk, self.size - i * self.chunk))
            except (CodecError, Aff4Error) as exc:
                raise Aff4Error(f"AFF4: chunk {i}: {exc}") from exc
            self._cache[i] = data
            if len(self._cache) > 32:
                self._cache.popitem(last=False)
        return data

    def read(self, off: int, n: int) -> bytes:
        n = max(0, min(n, self.size - off))
        out = bytearray()
        while len(out) < n:
            pos = off + len(out)
            c = self._chunk(pos // self.chunk)
            got = c[pos % self.chunk:pos % self.chunk + n - len(out)]
            if not got:
                raise Aff4Error("AFF4: chunk shorter than the stream says")
            out += got
        return bytes(out)


class MapStream:
    def __init__(self, img: Any, urn: str, depth: int) -> None:
        p = img.graph[urn]
        self.size = int_of(p, "size")
        raw, idx = img.members.get(urn + "/map"), img.members.get(urn + "/idx")
        if raw is None or idx is None:
            raise Aff4Error("AFF4: map without map/idx members")
        names = [x for x in idx.read(MAX_IDX).decode("utf-8", "replace").split("\n") if x]
        data = raw.read(MAX_MAP)
        ranges = sorted(struct.unpack_from("<QQQI", data, i) for i in range(0, len(data) - 27, 28))
        if any(r[3] >= len(names) for r in ranges):
            raise Aff4Error("AFF4: map range points past its idx")
        self.starts = [r[0] for r in ranges]
        self.ranges = ranges
        self.targets = [img.stream(n, depth + 1) for n in names]
        gap = one(p, "mapGapDefaultStream")
        self.gap = img.stream(str(gap), depth + 1) if gap else Symbolic(b"\0")

    def read(self, off: int, n: int) -> bytes:
        n = max(0, min(n, self.size - off))
        out = bytearray()
        while len(out) < n:
            pos = off + len(out)
            i = bisect.bisect_right(self.starts, pos) - 1
            r = self.ranges[i] if i >= 0 else None
            if r is not None and pos < r[0] + r[1]:
                take = min(n - len(out), r[0] + r[1] - pos)
                got = self.targets[r[3]].read(r[2] + pos - r[0], take)
            else:
                nxt = self.starts[i + 1] if i + 1 < len(self.starts) else self.size
                take = min(n - len(out), nxt - pos)
                got = self.gap.read(pos, take)
            if len(got) != take:
                raise Aff4Error("AFF4: map target shorter than the map says")
            out += got
        return bytes(out)
