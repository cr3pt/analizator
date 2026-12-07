# FILE: src/analizator/artifacts/bookmark.py
"""macOS bookmark ("book") blob parser: target path, volume and creation times (T-015c).

Layout as documented by plaso/mac_alias research: 48-byte header, then a data area whose first
u32 is the offset of the table of contents; records are (u32 length, u32 type, payload).
"""
import math
import struct
from typing import Any

from analizator.timeutil import from_cocoa

HEADER = 48
MAX_BOOKMARK = 1 << 20
MAX_TOC = 256
MAX_TOCS = 8
KEY_PATH, KEY_CREATED, KEY_VOL_PATH, KEY_VOL_NAME, KEY_VOL_CREATED, KEY_NAME = (
    0x1004, 0x1040, 0x2002, 0x2010, 0x2013, 0xF017)


class BookmarkError(ValueError):
    pass


def _record(data: bytes, off: int, depth: int = 0) -> Any:
    if off + 8 > len(data) or depth > 2:
        raise BookmarkError(f"record at {off} out of bounds")
    length, rtype = struct.unpack_from("<II", data, off)
    body = data[off + 8 : off + 8 + length]
    if len(body) != length:
        raise BookmarkError(f"record at {off} truncated")
    kind = rtype & 0xFFFFFF00 if rtype < 0x1000 else rtype
    if rtype == 0x0101:
        return body.decode("utf-8", "replace")
    if rtype == 0x0601:  # array of record offsets
        return [_record(data, o, depth + 1) for (o,) in struct.iter_unpack("<I", body[: length - length % 4])][:256]
    if rtype == 0x0400 and length == 8:
        t = struct.unpack(">d", body)[0]
        return from_cocoa(t) if math.isfinite(t) and abs(t) < 1e11 else None
    if kind == 0x0300 and length in (4, 8):
        return int.from_bytes(body, "little")
    return body[:256]


def parse(blob: bytes) -> dict[str, Any]:
    if len(blob) > MAX_BOOKMARK or len(blob) < HEADER + 4 or blob[:4] not in (b"book", b"alis"):
        raise BookmarkError("not a bookmark")
    size, _, data_off = struct.unpack_from("<III", blob, 4)
    if size != len(blob) or data_off != HEADER:
        raise BookmarkError(f"bad bookmark header (size={size}, data={data_off})")
    data = blob[data_off:]
    toc_off = struct.unpack_from("<I", data, 0)[0]
    fields: dict[int, Any] = {}
    for _ in range(MAX_TOCS):
        if toc_off == 0:
            break
        if toc_off + 20 > len(data):
            raise BookmarkError("table of contents out of bounds")
        _, magic, _, next_toc, count = struct.unpack_from("<IIIII", data, toc_off)
        if magic != 0xFFFFFFFE or count > MAX_TOC or toc_off + 20 + 12 * count > len(data):
            raise BookmarkError("bad table of contents")
        for i in range(count):
            key, off = struct.unpack_from("<II", data, toc_off + 20 + 12 * i)
            if key in (KEY_PATH, KEY_CREATED, KEY_VOL_PATH, KEY_VOL_NAME, KEY_VOL_CREATED, KEY_NAME):
                fields.setdefault(key, _record(data, off))
        toc_off = next_toc
    return _summary(fields)


def _summary(f: dict[int, Any]) -> dict[str, Any]:
    comps = f.get(KEY_PATH)
    path = "/" + "/".join(str(c) for c in comps) if isinstance(comps, list) else None
    out = {"path": path, "volume_path": f.get(KEY_VOL_PATH), "volume_name": f.get(KEY_VOL_NAME),
           "created_ns": f.get(KEY_CREATED), "volume_created_ns": f.get(KEY_VOL_CREATED),
           "name": f.get(KEY_NAME)}
    return {k: v for k, v in out.items() if isinstance(v, str | int)}
