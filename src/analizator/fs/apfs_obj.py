# FILE: src/analizator/fs/apfs_obj.py
"""Own APFS object layer (T-010d): checksums, container superblock, object map, B-tree nodes.

Only what is needed to reach snapshots that libfsapfs-python does not expose. Every structure is
read through a bounded block reader and validated (checksum, type, bounds) before use, because
the evidence is hostile (SPEC 4.5). Layout per Apple File System Reference (2020-06-22).
"""
import struct
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from analizator.contracts.protocols import ImageSource

OBJ_TYPE_MASK = 0x0000FFFF
T_NX_SUPERBLOCK, T_BTREE, T_BTREE_NODE, T_OMAP, T_FS = 0x01, 0x02, 0x03, 0x0B, 0x0D
BTNODE_ROOT, BTNODE_LEAF, BTNODE_FIXED = 1, 2, 4
OMAP_VAL_DELETED = 1
MAX_DEPTH = 16
MAX_BLOCK = 65536
_M32 = 0xFFFFFFFF


class ApfsFormatError(Exception):
    pass


def fletcher64(block: bytes) -> int:
    """APFS object checksum over block[8:] (Fletcher-64 on little-endian 32-bit words)."""
    words = struct.unpack_from(f"<{(len(block) - 8) // 4}I", block, 8)
    n = len(words)
    s1 = sum(words) % _M32
    s2 = sum((n - i) * w for i, w in enumerate(words)) % _M32
    lo = _M32 - ((s1 + s2) % _M32)
    hi = _M32 - ((s1 + lo) % _M32)
    return (hi << 32) | lo


def checksum_ok(block: bytes) -> bool:
    return len(block) >= 64 and block[:8] != b"\0" * 8 and \
        struct.unpack_from("<Q", block)[0] == fletcher64(block)


@dataclass(frozen=True, slots=True)
class ObjHeader:
    oid: int
    xid: int
    type: int
    subtype: int


def header(block: bytes) -> ObjHeader:
    _, oid, xid, t, sub = struct.unpack_from("<QQQII", block)
    return ObjHeader(oid, xid, t & OBJ_TYPE_MASK, sub)


class Blocks:
    """Block reader over one APFS container window of an ImageSource."""

    def __init__(self, src: ImageSource, offset: int, length: int, block_size: int = 4096) -> None:
        self.src, self.offset, self.length, self.bs = src, offset, length, block_size

    def read(self, paddr: int, count: int = 1) -> bytes:
        if paddr < 0 or count < 1 or (paddr + count) * self.bs > self.length:
            raise ApfsFormatError(f"block {paddr} outside the container")
        data = self.src.read_at(self.offset + paddr * self.bs, count * self.bs)
        if len(data) != count * self.bs:
            raise ApfsFormatError(f"short read at block {paddr}")
        return data

    def obj(self, paddr: int, want_type: int | None = None) -> bytes:
        b = self.read(paddr)
        if not checksum_ok(b):
            raise ApfsFormatError(f"bad checksum in object at block {paddr}")
        if want_type is not None and header(b).type != want_type:
            raise ApfsFormatError(f"block {paddr}: type {header(b).type:#x}, expected {want_type:#x}")
        return b


@dataclass(frozen=True, slots=True)
class Container:
    block_size: int
    block_count: int
    xid: int
    omap_oid: int
    fs_oids: tuple[int, ...]


def _parse_nxsb(b: bytes) -> Container:
    if b[32:36] != b"NXSB":
        raise ApfsFormatError("no NXSB magic")
    bs, count = struct.unpack_from("<IQ", b, 36)
    if bs < 4096 or bs > MAX_BLOCK or bs & (bs - 1):
        raise ApfsFormatError(f"implausible block size {bs}")
    omap = struct.unpack_from("<Q", b, 160)[0]
    maxfs = min(struct.unpack_from("<I", b, 180)[0], 100)
    fs = tuple(x for x in struct.unpack_from(f"<{maxfs}Q", b, 184) if x)
    return Container(bs, count, header(b).xid, omap, fs)


def open_container(src: ImageSource, offset: int, length: int) -> tuple[Blocks, Container]:
    """Block 0 tells the checkpoint area; the newest valid superblock there wins."""
    first = src.read_at(offset, 4096)
    nx = _parse_nxsb(first)
    blk = Blocks(src, offset, length, nx.block_size)
    b0 = blk.read(0)
    best = nx if checksum_ok(b0) else None
    desc_blocks, = struct.unpack_from("<I", b0, 104)
    desc_base, = struct.unpack_from("<Q", b0, 112)
    if not desc_blocks & 0x80000000:  # contiguous descriptor area (a tree is not supported)
        for i in range(min(desc_blocks, 4096)):
            try:
                b = blk.read(desc_base + i)
            except ApfsFormatError:
                break
            if b[32:36] == b"NXSB" and checksum_ok(b) and header(b).type == T_NX_SUPERBLOCK:
                cand = _parse_nxsb(b)
                if best is None or cand.xid > best.xid:
                    best = cand
    if best is None:
        raise ApfsFormatError("no valid container superblock")
    return blk, best


@dataclass(frozen=True, slots=True)
class Node:
    level: int
    leaf: bool
    entries: list[tuple[bytes, bytes]]


def parse_node(b: bytes, fixed: tuple[int, int] | None = None) -> Node:
    """B-tree node -> (key, value) bytes; fixed=(key_size, val_size) for fixed-size trees."""
    if header(b).type not in (T_BTREE, T_BTREE_NODE):
        raise ApfsFormatError(f"not a B-tree node (type {header(b).type:#x})")
    flags, level, nkeys, toc_off, toc_len = struct.unpack_from("<HHIHH", b, 32)
    leaf, root = bool(flags & BTNODE_LEAF), bool(flags & BTNODE_ROOT)
    start = 56
    key_base = start + toc_off + toc_len
    val_end = len(b) - (40 if root else 0)
    is_fixed = bool(flags & BTNODE_FIXED)
    step = 4 if is_fixed else 8
    if toc_off + nkeys * step > toc_len or key_base > val_end:
        raise ApfsFormatError("B-tree table of contents out of bounds")
    out: list[tuple[bytes, bytes]] = []
    for i in range(nkeys):
        p = start + toc_off + i * step
        if is_fixed:
            if fixed is None:
                raise ApfsFormatError("fixed-size node without known sizes")
            k_off, v_off = struct.unpack_from("<HH", b, p)
            k_len, v_len = fixed[0], (fixed[1] if leaf else 8)
        else:
            k_off, k_len, v_off, v_len = struct.unpack_from("<HHHH", b, p)
        k0, v0 = key_base + k_off, val_end - v_off
        if k0 + k_len > val_end or v0 < key_base or v0 + v_len > val_end:
            raise ApfsFormatError("B-tree entry out of bounds")
        out.append((b[k0:k0 + k_len], b[v0:v0 + v_len]))
    return Node(level, leaf, out)


Resolve = Callable[[int], int]  # child oid -> physical block (identity for physical trees)


def walk_from(blk: Blocks, root_paddr: int, resolve: Resolve, before: Callable[[bytes], bool],
              fixed: tuple[int, int] | None = None) -> Iterator[tuple[bytes, bytes]]:
    """Leaf records in key order, starting at the subtree that may hold the first key for which
    before(key) is False. Callers stop iterating once keys pass their range."""
    def rec(paddr: int, depth: int) -> Iterator[tuple[bytes, bytes]]:
        if depth > MAX_DEPTH:
            raise ApfsFormatError("B-tree too deep")
        node = parse_node(blk.obj(paddr), fixed)
        if node.leaf:
            yield from node.entries
            return
        i = 0
        while i + 1 < len(node.entries) and before(node.entries[i + 1][0]):
            i += 1
        for _, v in node.entries[i:]:
            yield from rec(resolve(struct.unpack_from("<Q", v)[0]), depth + 1)
    yield from rec(root_paddr, 0)


class Omap:
    """Object map: virtual oid -> physical block for the newest xid <= max_xid."""

    def __init__(self, blk: Blocks, omap_paddr: int, max_xid: int | None = None) -> None:
        b = blk.obj(omap_paddr, T_OMAP)
        self.blk, self.tree, self.max_xid = blk, struct.unpack_from("<Q", b, 48)[0], max_xid
        self._cache: dict[int, int] = {}

    def lookup(self, oid: int) -> int:
        if oid in self._cache:
            return self._cache[oid]
        best: tuple[int, int] | None = None
        for k, v in walk_from(self.blk, self.tree, lambda x: x, lambda k: _ok(k) < (oid, 0), (16, 16)):
            koid, kxid = _ok(k)
            if koid > oid:
                break
            if koid == oid and (self.max_xid is None or kxid <= self.max_xid):
                flags, _, paddr = struct.unpack_from("<IIQ", v)
                best = (kxid, -1 if flags & OMAP_VAL_DELETED else paddr)
        if best is None or best[1] < 0:
            raise ApfsFormatError(f"object {oid} not in the object map")
        self._cache[oid] = best[1]
        return best[1]


def _ok(k: bytes) -> tuple[int, int]:
    return struct.unpack_from("<QQ", k)  # type: ignore[return-value]
