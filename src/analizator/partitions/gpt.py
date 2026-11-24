"""GPT parser with header/entry CRC checks and backup-header fallback."""
import struct
import uuid
import zlib
from typing import TYPE_CHECKING

from analizator.contracts.types import Partition

if TYPE_CHECKING:
    from analizator.contracts.protocols import ImageSource

SIG = b"EFI PART"
MAX_ENTRIES = 16384


def _header(src: "ImageSource", lba: int, sector: int) -> bytes | None:
    raw = src.read_at(lba * sector, sector)
    if len(raw) < 92 or raw[:8] != SIG:
        return None
    hsize = struct.unpack_from("<I", raw, 12)[0]
    if not 92 <= hsize <= len(raw):
        return None
    crc = struct.unpack_from("<I", raw, 16)[0]
    chk = bytearray(raw[:hsize])
    chk[16:20] = b"\0\0\0\0"
    return raw[:hsize] if zlib.crc32(bytes(chk)) == crc else None


def parse_gpt(
    src: "ImageSource", size: int, sector: int
) -> tuple[list[Partition], list[str]] | None:
    warns: list[str] = []
    hdr = _header(src, 1, sector)
    if hdr is None:
        total = size // sector
        hdr = _header(src, total - 1, sector) if total > 2 else None
        if hdr is None:
            return None
        warns.append("primary GPT header invalid, using backup header")
    elba, num, esize, ecrc = struct.unpack_from("<QIII", hdr, 72)
    if esize < 128 or esize > 1024 or esize % 8 or num > MAX_ENTRIES:
        warns.append("implausible GPT entry array geometry")
        return [], warns
    raw = src.read_at(elba * sector, num * esize)
    if len(raw) < num * esize:
        warns.append("GPT entry array truncated")
    elif zlib.crc32(raw) != ecrc:
        warns.append("GPT entry array CRC mismatch")
    return _entries(raw, num, esize, sector), warns


def _entries(raw: bytes, num: int, esize: int, sector: int) -> list[Partition]:
    parts: list[Partition] = []
    for i in range(min(num, len(raw) // esize)):
        e = raw[i * esize : (i + 1) * esize]
        if e[:16] == b"\0" * 16:
            continue
        first, last = struct.unpack_from("<QQ", e, 32)
        if last < first:
            continue
        name = e[56:128].decode("utf-16le", "replace").split("\0")[0]
        type_id = str(uuid.UUID(bytes_le=bytes(e[:16]))).upper()
        parts.append(
            Partition(i + 1, first * sector, (last - first + 1) * sector, "gpt", type_id, name or None)
        )
    return parts
