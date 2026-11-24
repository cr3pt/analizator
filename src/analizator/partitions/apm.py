"""Apple Partition Map parser (big-endian)."""
import struct
from typing import TYPE_CHECKING

from analizator.contracts.types import Partition

if TYPE_CHECKING:
    from analizator.contracts.protocols import ImageSource

MAX_ENTRIES = 256


def _cstr(b: bytes) -> str:
    return b.split(b"\0")[0].decode("ascii", "replace")


def parse_apm(src: "ImageSource") -> tuple[list[Partition], list[str]] | None:
    ddm = src.read_at(0, 512)
    if len(ddm) < 512 or ddm[:2] != b"ER":
        return None
    bs = struct.unpack_from(">H", ddm, 2)[0]
    warns: list[str] = []
    if bs not in (512, 1024, 2048, 4096):
        warns.append(f"unusual APM block size {bs}, assuming 512")
        bs = 512
    first = src.read_at(bs, 512)
    if len(first) < 512 or first[:2] != b"PM":
        return None
    count = struct.unpack_from(">I", first, 4)[0]
    if count > MAX_ENTRIES:
        warns.append("APM entry count capped")
        count = MAX_ENTRIES
    parts: list[Partition] = []
    for i in range(count):
        ent = src.read_at(bs * (i + 1), 512)
        if len(ent) < 512 or ent[:2] != b"PM":
            warns.append(f"invalid APM entry {i + 1}")
            break
        start, n = struct.unpack_from(">II", ent, 8)
        ptype = _cstr(ent[48:80])
        if ptype == "Apple_Free" or n == 0:
            continue
        parts.append(Partition(i + 1, start * bs, n * bs, "apm", ptype, _cstr(ent[16:48]) or None))
    return parts, warns
