# FILE: src/analizator/imageio/aff4.py
"""AFF4 Standard v1.0 images (T-067), own reader; decoded only in the worker.

A container is a ZIP (also ZIP64) with information.turtle. The image (aff4:Image/DiskImage)
names its dataStream: an aff4:Map (map: 28-byte ranges <map offset, length, target offset,
target index>, idx: target IRIs, gaps from aff4:mapGapDefaultStream) or an aff4:ImageStream
(bevies <stream>/NNNNNNNN of chunks with a .index of <offset u64, length u32>). Targets may be
symbolic (Zero, UnknownData, UnreadableData, SymbolicStreamXX) or live in another container of
a striped set (<name>_N.aff4: every file of the set is opened). Encrypted and logical
containers are refused. Untrusted input: sizes, counts and offsets are bounded and checked."""
import struct
import zipfile
import zlib
from typing import Any
from urllib.parse import unquote

from analizator.contracts.types import ImageInfo
from analizator.imageio.aff4_streams import (
    AFF4,
    Aff4Error,
    ImageStream,
    MapStream,
    int_of,
    one,
    symbolic,
)
from analizator.imageio.aff4_turtle import RDF_TYPE, Literal, TurtleError, parse


class _BlobFile:
    """Seekable read-only file over a blob (pread) for zipfile."""

    def __init__(self, blob: Any) -> None:
        self._b, self._pos = blob, 0

    def seekable(self) -> bool:
        return True

    def seek(self, off: int, whence: int = 0) -> int:
        self._pos = off if whence == 0 else (self._pos + off if whence == 1 else self._b.size + off)
        return self._pos

    def tell(self) -> int:
        return self._pos

    def read(self, n: int = -1) -> bytes:
        n = self._b.size - self._pos if n is None or n < 0 else n
        data = self._b.pread(min(n, max(0, self._b.size - self._pos)), self._pos)
        self._pos += len(data)
        return bytes(data)


class _Member:
    def __init__(self, zf: zipfile.ZipFile, info: zipfile.ZipInfo) -> None:
        self.zf, self.info = zf, info

    def read(self, limit: int) -> bytes:
        if self.info.file_size > limit:
            raise Aff4Error(f"AFF4: member {self.info.filename[:80]} too large")
        return self.read_at(0, self.info.file_size)

    def read_at(self, off: int, n: int) -> bytes:
        if off < 0 or n < 0 or off + n > self.info.file_size:
            raise Aff4Error("AFF4: read outside a member")
        try:
            with self.zf.open(self.info) as fh:  # stored members seek directly; others decompress forward
                fh.seek(off)
                data = fh.read(n)
        except (zipfile.BadZipFile, NotImplementedError, OSError, EOFError, zlib.error) as exc:
            raise Aff4Error(f"AFF4: member {self.info.filename[:80]}: {exc}") from exc
        if len(data) != n:
            raise Aff4Error("AFF4: short member")
        return data


class Aff4Image:
    """ImageSource of the disk image in a container set (blobs: first = the file opened)."""

    def __init__(self, blobs: list[Any]) -> None:
        self._zips: list[zipfile.ZipFile] = []
        self.graph: dict[str, dict[str, list[object]]] = {}
        self.members: dict[str, _Member] = {}
        self._streams: dict[str, Any] = {}
        try:
            for blob in blobs:
                zf = zipfile.ZipFile(_BlobFile(blob))  # type: ignore[arg-type]
                self._zips.append(zf)
                volume = (zf.comment or b"").decode("utf-8", "replace").strip()
                turtle = None
                for info in zf.infolist():  # the first file of a set wins name clashes
                    name = unquote(info.filename)
                    member = _Member(zf, info)
                    turtle = member if name == "information.turtle" else turtle
                    self.members.setdefault(name, member)
                    if volume and "://" not in name:
                        self.members.setdefault(f"{volume}/{name}", member)
                if turtle is None:
                    raise Aff4Error("not an AFF4 container (no information.turtle)")
                for s, props in parse(turtle.read(16 << 20)).items():
                    dst = self.graph.setdefault(s, {})
                    for p, objs in props.items():
                        dst.setdefault(p, []).extend(o for o in objs if o not in dst.get(p, []))
        except (zipfile.BadZipFile, TurtleError, OSError, EOFError, NotImplementedError, struct.error) as exc:
            raise Aff4Error(f"AFF4: {exc}") from exc
        self.image, self._stream = self._find_image()
        self._size = int_of(self.graph.get(self.image, {}), "size") if one(self.graph.get(self.image, {}), "size") \
            else self._stream.size

    def _types(self, s: str) -> set[str]:
        return {str(t) for t in self.graph.get(s, {}).get(RDF_TYPE, [])}

    def _find_image(self) -> tuple[str, Any]:
        for s in self.graph:
            t = self._types(s)
            if AFF4 + "EncryptedStream" in t:
                raise Aff4Error("encrypted AFF4 containers are not supported")
        images = [s for s in self.graph if AFF4 + "Image" in self._types(s) and one(self.graph[s], "dataStream")]
        if not images:
            raise Aff4Error("AFF4 container without a disk image (logical containers are not supported)")
        disk = sorted(images, key=lambda s: (AFF4 + "DiskImage" not in self._types(s), s))[0]
        return disk, self.stream(str(one(self.graph[disk], "dataStream")), 0)

    def stream(self, urn: str, depth: int) -> Any:
        if depth > 8:
            raise Aff4Error("AFF4: stream references nest too deep")
        cached = self._streams.get(urn)
        if cached is not None:
            return cached
        sym = symbolic(urn)
        if sym is not None:
            return sym
        t = self._types(urn)
        if AFF4 + "Map" in t:
            s: Any = MapStream(self, urn, depth)
        elif AFF4 + "ImageStream" in t:
            s = ImageStream(self, urn)
        else:
            raise Aff4Error(f"AFF4: stream {urn[:100]} not found in the container set")
        self._streams[urn] = s
        return s

    def info(self) -> ImageInfo:
        bs = one(self.graph.get(self.image, {}), "blockSize")
        sector = int(bs.value) if isinstance(bs, Literal) and bs.value.isdigit() and 0 < int(bs.value) <= 65536 else 512
        return ImageInfo("<aff4>", self._size, "aff4", sector)

    def read_at(self, offset: int, size: int) -> bytes:
        size = max(0, min(size, self._size - offset))
        return self._stream.read(offset, size) if size and offset >= 0 else b""

    def metadata(self) -> dict[str, str]:
        out: dict[str, str] = {}
        for s, props in self.graph.items():
            if s == self.image or AFF4 + "CaseDetails" in self._types(s) or AFF4 + "TimeStamps" in self._types(s):
                for p, objs in props.items():
                    if p.startswith(AFF4) and objs and isinstance(objs[0], Literal):
                        out.setdefault(p[len(AFF4):], str(objs[0].value)[:256])
        return out

    def stored_hashes(self) -> dict[str, str]:
        return {}  # AFF4 hashes cover streams and block maps, not the plain image bytes

    def acquired(self) -> str:
        return self.metadata().get("startTime", "")

    def close(self) -> None:
        for zf in self._zips:
            zf.close()


def is_aff4(first: bytes, tail: bytes) -> bool:
    """ZIP whose first member or central directory names AFF4 metadata (no ZIP parsing here)."""
    if first[:4] != b"PK\x03\x04" or len(first) < 30:
        return False
    n = struct.unpack_from("<H", first, 26)[0]
    name = first[30:30 + n]
    return name in (b"container.description", b"version.txt", b"information.turtle") or b"information.turtle" in tail


def segment_names(path: str, limit: int = 1000) -> list[str]:
    """A striped set <name>_1.aff4, <name>_2.aff4, ...: the opened file first, then the others
    (names only; nothing is read). Any other name is a single container."""
    import os
    import re

    m = re.fullmatch(r"(.*)_(\d+)(\.aff4)", path, re.IGNORECASE)
    if not m:
        return [path]
    names, i = [path], 1
    while len(names) <= limit:
        name = f"{m.group(1)}_{i}{m.group(3)}"
        if not os.path.isfile(name):
            break
        if os.path.abspath(name) != os.path.abspath(path):
            names.append(name)
        i += 1
    return names
