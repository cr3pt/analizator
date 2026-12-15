# FILE: src/analizator/fs/vss.py
"""Volume Shadow Copies (VSS) of an NTFS volume (T-066), own parser; runs only in the worker.

Volume header at 0x1E00 -> catalog (16 KiB blocks: entry 2 = store size/time, entry 3 = where the
store lives) -> per store: store header + information, block list (32-byte descriptors), current
and previous bitmaps. Layout and the reading rules (forwarders, overlays, reverse list, bitmaps;
stores applied newest first over the live volume) follow the libvshadow format documentation.
Every offset comes from the evidence: checked against the volume, chains are bounded.
"""
import struct
import uuid
from dataclasses import dataclass, field
from typing import Any

VSS_GUID = uuid.UUID("3808876b-c176-4e48-b7ae-04046e6cc752").bytes_le
HEADER_OFFSET = 0x1E00
BLOCK = 0x4000
MAX_CHAIN = 1 << 20  # blocks in one linked list (16 GiB of metadata)
MAX_STORES = 512
FORWARDER, OVERLAY, NOT_USED = 1, 2, 4
EPOCH_DELTA = 116444736000000000  # FILETIME of 1970-01-01


class VssError(ValueError):
    pass


@dataclass(slots=True)
class Desc:
    original: int
    relative: int
    offset: int
    flags: int
    bitmap: int
    overlay: Desc | None = None


@dataclass(slots=True)
class Store:
    index: int  # 1 = oldest
    identifier: str
    volume_size: int
    creation_ns: int
    header_offset: int
    list_offset: int
    bitmap_offset: int
    previous_bitmap_offset: int
    info: dict[str, Any] = field(default_factory=dict)
    fwd: dict[int, Desc] | None = None
    rev: dict[int, Desc] = field(default_factory=dict)
    current: bytearray = field(default_factory=bytearray)
    previous: bytearray | None = None


def _guid(b: bytes) -> str:
    return str(uuid.UUID(bytes_le=b))


class Volume:
    """The VSS metadata of one NTFS volume (`image` = the partition window)."""

    def __init__(self, image: Any) -> None:
        self.image, self.size = image, int(image.info().size)
        head = self._read(HEADER_OFFSET, 128) if self.size >= HEADER_OFFSET + 128 else b""
        if head[:16] != VSS_GUID or struct.unpack_from("<I", head, 20)[0] != 1:
            raise VssError("no Volume Shadow Copy header (not NTFS, or VSS never enabled)")
        self.version = struct.unpack_from("<I", head, 16)[0]
        self.catalog_offset = struct.unpack_from("<Q", head, 48)[0]
        self.stores = self._catalog() if self.catalog_offset else []

    def _read(self, off: int, n: int) -> bytes:
        if off < 0 or n < 0 or off + n > self.size:
            raise VssError(f"VSS: offset {off:#x} outside the volume")
        data = bytes(self.image.read_at(off, n))
        if len(data) != n:
            raise VssError("VSS: short read")
        return data

    def _chain(self, first: int, record_type: int) -> list[bytes]:
        out: list[bytes] = []
        off, seen = first, set()
        while off:
            if off in seen or len(out) >= MAX_CHAIN or off % 512:
                raise VssError("VSS: bad block chain")
            seen.add(off)
            blk = self._read(off, BLOCK)
            if blk[:16] != VSS_GUID or struct.unpack_from("<I", blk, 20)[0] != record_type:
                raise VssError(f"VSS: block at {off:#x} is not of type {record_type}")
            out.append(blk)
            off = struct.unpack_from("<Q", blk, 40)[0]
        return out

    def _catalog(self) -> list[Store]:
        e2: dict[bytes, tuple[int, int]] = {}
        found: list[Store] = []
        for blk in self._chain(self.catalog_offset, 2):
            for pos in range(128, BLOCK, 128):
                kind = struct.unpack_from("<Q", blk, pos)[0]
                sid = blk[pos + 16:pos + 32]
                if kind == 2:
                    size, = struct.unpack_from("<Q", blk, pos + 8)
                    e2[sid] = (size, struct.unpack_from("<Q", blk, pos + 48)[0])
                elif kind == 3 and sid in e2 and len(found) < MAX_STORES:
                    lst = struct.unpack_from("<Q", blk, pos + 8)[0]
                    hdr, _ranges, bmp = struct.unpack_from("<QQQ", blk, pos + 32)
                    prev = struct.unpack_from("<Q", blk, pos + 72)[0]
                    size, ft = e2[sid]
                    ns = (ft - EPOCH_DELTA) * 100 if ft > EPOCH_DELTA else 0
                    found.append(Store(0, _guid(sid), size, ns, hdr, lst, bmp, prev))
        found.sort(key=lambda s: s.creation_ns)
        for i, s in enumerate(found, 1):
            s.index = i
            s.info = self._store_info(s)
        return found

    def _store_info(self, s: Store) -> dict[str, Any]:
        blk = self._read(s.header_offset, BLOCK)
        if blk[:16] != VSS_GUID or struct.unpack_from("<I", blk, 20)[0] != 4:
            raise VssError("VSS: bad store header")
        d = blk[128:]
        flags = struct.unpack_from("<I", d, 56)[0]
        n1 = min(struct.unpack_from("<H", d, 64)[0], 512)
        machine = d[66:66 + n1].decode("utf-16-le", "replace")
        n2 = min(struct.unpack_from("<H", d, 66 + n1)[0], 512)
        service = d[68 + n1:68 + n1 + n2].decode("utf-16-le", "replace")
        return {"index": s.index, "identifier": s.identifier, "shadow_copy_id": _guid(d[16:32]),
                "shadow_copy_set_id": _guid(d[32:48]), "creation_ns": s.creation_ns, "volume_size": s.volume_size,
                "attribute_flags": flags, "machine": machine, "service_machine": service}

    def load(self, s: Store) -> None:
        if s.fwd is not None:
            return
        s.fwd = {}
        for blk in self._chain(s.list_offset, 3):
            for pos in range(128, BLOCK - 31, 32):
                ent = blk[pos:pos + 32]
                if ent != bytes(32):
                    _insert(s, Desc(*struct.unpack("<QQQII", ent)))
        s.current = self._bitmap(s.bitmap_offset)
        s.previous = self._bitmap(s.previous_bitmap_offset) if s.previous_bitmap_offset else None

    def _bitmap(self, first: int) -> bytearray:
        out = bytearray()
        for blk in self._chain(first, 6):
            out += blk[128:]
        return out


def _insert(s: Store, d: Desc) -> None:
    """One block descriptor into the forward/reverse maps (rules of the format documentation)."""
    fwd, rev = s.fwd, s.rev
    assert fwd is not None
    if d.flags & NOT_USED or d.original % BLOCK:
        return
    if not d.flags & OVERLAY:
        r = rev.pop(d.original, None)
        if r is not None:
            d.original = r.original
    if d.flags & FORWARDER and d.original == d.relative:
        return
    ex = fwd.get(d.original)
    if ex is not None:
        if d.flags & OVERLAY:
            ov = ex if ex.flags & OVERLAY else ex.overlay
            if ov is not None:
                ov.bitmap |= d.bitmap
            else:
                ex.overlay = d
            return
        fwd[d.original] = d
        if ex.flags & OVERLAY:
            if rev.get(ex.relative) is ex:
                del rev[ex.relative]
            d.overlay = ex
        else:
            d.overlay = ex.overlay
    else:
        fwd[d.original] = d
    if d.flags & FORWARDER:
        rev[d.relative] = d


def _bit(bitmap: bytearray | None, off: int) -> bool:
    i = off // BLOCK
    return bitmap is not None and i // 8 < len(bitmap) and bool(bitmap[i // 8] >> (i % 8) & 1)
