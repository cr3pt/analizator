"""MBR parser with extended/logical partition chains (EBR)."""
import struct
from typing import TYPE_CHECKING

from analizator.contracts.types import Partition

if TYPE_CHECKING:
    from analizator.contracts.protocols import ImageSource

EXT_TYPES = frozenset({0x05, 0x0F, 0x85})
MAX_LOGICAL = 128
SIG = b"\x55\xaa"


def _entry(data: bytes, slot: int) -> tuple[int, int, int, int]:
    off = 446 + 16 * slot
    start, count = struct.unpack_from("<II", data, off + 8)
    return data[off], data[off + 4], start, count


def parse_mbr(src: "ImageSource", sector: int) -> tuple[list[Partition], list[str]] | None:
    data = src.read_at(0, 512)
    if len(data) < 512 or data[510:512] != SIG:
        return None
    entries = [_entry(data, i) for i in range(4)]
    if any(e[0] not in (0, 0x80) for e in entries):
        return None
    used = [(i, e) for i, e in enumerate(entries) if e[1] and e[3]]
    if not used:
        return None
    parts: list[Partition] = []
    warns: list[str] = []
    ext_base: int | None = None
    for slot, (_, ptype, start, count) in used:
        if ptype in EXT_TYPES:
            if ext_base is not None:
                warns.append("multiple extended partitions")
            else:
                ext_base = start
            continue
        if ptype == 0xEE:
            warns.append("protective MBR without valid GPT")
        parts.append(Partition(slot + 1, start * sector, count * sector, "mbr", f"{ptype:02X}"))
    if ext_base is not None:
        parts += _logicals(src, ext_base, sector, warns)
    return parts, warns


def _logicals(src: "ImageSource", base: int, sector: int, warns: list[str]) -> list[Partition]:
    out: list[Partition] = []
    seen: set[int] = set()
    lba = base
    for _ in range(MAX_LOGICAL):
        if lba in seen:
            warns.append(f"EBR loop at LBA {lba}")
            break
        seen.add(lba)
        data = src.read_at(lba * sector, 512)
        if len(data) < 512 or data[510:512] != SIG:
            warns.append(f"invalid EBR at LBA {lba}")
            break
        _, t0, s0, c0 = _entry(data, 0)
        _, t1, s1, _ = _entry(data, 1)
        if t0 and c0:
            out.append(
                Partition(5 + len(out), (lba + s0) * sector, c0 * sector, "mbr", f"{t0:02X}")
            )
        if t1 not in EXT_TYPES:
            break
        lba = base + s1
    else:
        warns.append("too many logical partitions")
    return out
