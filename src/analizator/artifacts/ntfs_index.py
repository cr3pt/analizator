# FILE: src/analizator/artifacts/ntfs_index.py
"""NTFS view indexes (T-052g): $INDEX_ROOT + $INDEX_ALLOCATION (INDX blocks) -> entries, plus slack.

Generic (non-$I30) index entry: data offset, data length, entry length, key length, flags, key at 16.
Entries past the used part of an INDX block (slack) are carved and marked `slack=True`: they are
remnants of removed entries (deleted object IDs, reparse points, quota owners).
Sources: libyal/libfsntfs "NTFS index", Carrier ch. 13, Microsoft INDEX_HEADER/INDEX_ENTRY layouts.
"""
import struct
from collections.abc import Iterator
from dataclasses import dataclass

from analizator.artifacts.ntfs_record import NtfsError, apply_fixup
from analizator.native_core import kernel

_index_ranges = kernel("index_ranges")

ENTRY_SUBNODE = 0x01
ENTRY_LAST = 0x02
MAX_ENTRIES = 1_000_000


@dataclass(frozen=True, slots=True)
class Entry:
    key: bytes
    data: bytes
    slack: bool = False
    block: int | None = None  # INDX block number (VCN / blocks), None = $INDEX_ROOT


@dataclass(frozen=True, slots=True)
class Root:
    attr_type: int
    collation: int
    block_size: int
    large: bool


def _entry_at(buf: bytes, off: int, end: int) -> tuple[Entry | None, int, int]:
    """(entry or None for the end marker, entry length, flags); NtfsError if it overruns."""
    if off + 16 > end:
        raise NtfsError(f"index entry at {off} overruns its node")
    dofs, dlen, _, elen, klen, flags = struct.unpack_from("<HHIHHH", buf, off)
    if elen < 16 or off + elen > end or elen & 7:
        raise NtfsError(f"index entry at {off}: bad length {elen}")
    if flags & ENTRY_LAST:
        return None, elen, flags
    if 16 + klen > elen or (dlen and (dofs < 16 or dofs + dlen > elen)):
        raise NtfsError(f"index entry at {off}: key/data past the entry")
    return Entry(bytes(buf[off + 16:off + 16 + klen]), bytes(buf[off + dofs:off + dofs + dlen])), elen, flags


def _node(buf: bytes, hdr: int, limit: int, block: int | None, slack: bool, *, used_node: bool = True) -> Iterator[Entry]:
    """Entries of one node whose INDEX_HEADER starts at `hdr`; slack entries carved when asked."""
    if _index_ranges and type(buf) is bytes and limit == len(buf):
        ranges = _index_ranges(buf, hdr, used_node, slack)
        if ranges is not None:
            for a, b, c, d, carved in ranges:
                yield Entry(buf[a:b], buf[c:d], carved, block)
            return
    first, used, alloc = struct.unpack_from("<III", buf, hdr)
    if not used_node:
        if slack:
            yield from _carve(buf, hdr + first, limit, block)
        return
    off, end = hdr + first, min(hdr + used, limit)
    while off < end:
        e, elen, _ = _entry_at(buf, off, end)
        off += elen
        if e is None:
            break
        yield Entry(e.key, e.data, False, block)
    if slack:
        yield from _carve(buf, (off + 7) & ~7, min(hdr + alloc, limit), block)


def _carve(buf: bytes, off: int, end: int, block: int | None) -> Iterator[Entry]:
    """Plausible entries in slack: aligned, consistent lengths, non-empty key, no end marker."""
    while off + 16 <= end:
        try:
            e, elen, flags = _entry_at(buf, off, end)
        except NtfsError:
            off += 8
            continue
        if e is None or not e.key or flags & ~(ENTRY_SUBNODE | ENTRY_LAST):
            off += 8
            continue
        yield Entry(e.key, e.data, True, block)
        off += elen


def parse_root(value: bytes) -> tuple[Root, list[Entry]]:
    if len(value) < 32:
        raise NtfsError("short $INDEX_ROOT")
    atype, coll, bsize = struct.unpack_from("<III", value, 0)
    large = bool(value[28] & 1)
    return Root(atype, coll, bsize, large), list(_node(value, 16, len(value), None, False))


def iter_alloc(data: bytes, block_size: int, bitmap: bytes | None, errors: list[str],
               slack: bool = True, what: str = "index") -> Iterator[Entry]:
    """Entries of every INDX block in use (per $BITMAP); unused blocks are carved as slack only."""
    if block_size not in (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536):
        raise NtfsError(f"implausible index block size {block_size}")
    for n in range(len(data) // block_size):
        raw = data[n * block_size:(n + 1) * block_size]
        in_use = bitmap is None or (n // 8 < len(bitmap) and bitmap[n // 8] >> (n % 8) & 1)
        if raw[:4] != b"INDX":
            if in_use and raw.strip(b"\0"):
                errors.append(f"{what}: block {n} has no INDX signature")
            continue
        try:
            buf = bytes(apply_fixup(raw, b"INDX"))
        except NtfsError as exc:
            errors.append(f"{what}: block {n}: {exc}")
            continue
        try:
            yield from _node(buf, 24, len(buf), n, slack, used_node=bool(in_use))
        except (NtfsError, struct.error) as exc:
            errors.append(f"{what}: block {n}: {exc}")


def entries(root_value: bytes, alloc: bytes | None, bitmap: bytes | None, errors: list[str],
            what: str = "index", slack: bool = True) -> list[Entry]:
    """All entries of one named index (root first, then INDX blocks), at most MAX_ENTRIES.

    Slack copies of keys that are still live (left behind by B-tree node splits) and repeated
    slack keys are dropped, so a slack entry is a key the index no longer holds."""
    root, out = parse_root(root_value)
    carved: list[Entry] = []
    if alloc:
        for e in iter_alloc(alloc, root.block_size, bitmap, errors, slack, what):
            (carved if e.slack else out).append(e)
            if len(out) + len(carved) >= MAX_ENTRIES:
                errors.append(f"{what}: only the first {MAX_ENTRIES} entries read")
                break
    seen = {e.key for e in out}
    for e in carved:
        if e.key not in seen:
            seen.add(e.key)
            out.append(e)
    return out
