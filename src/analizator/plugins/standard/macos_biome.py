# FILE: src/analizator/plugins/standard/macos_biome.py
"""Biome streams (T-016c): SEGB v1 (macOS 13) and v2 (macOS 14+) record files.

Layout as documented by CCL Forensics' ccl-segb (MIT):
- v1: 56-byte header, u32 end-of-data at 0, "SEGB" at 52; records = i32 length, i32 state,
  f64 time1, f64 time2 (Mac Absolute), u32 crc32, i32 unknown, data, padded to 8.
- v2: "SEGB", i32 entry count, f64 creation, 16 bytes; trailer of count x (i32 end offset
  relative to byte 32, i32 state, f64 time) at file end; records = u32 crc32, i32, data, padded to 4.
Payloads are protobuf without a public schema: strings are extracted generically.
"""
import hashlib
import re
import struct
import zlib
from collections.abc import Iterable, Iterator
from typing import TYPE_CHECKING, Any

from analizator.contracts.types import Artifact, FileEntry
from analizator.timeutil import from_cocoa

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MODULE = "macos.biome"
MAX_FILE = 64 << 20
MAX_RECORDS = 200_000
MAX_STRINGS = 20
STATES = {1: "written", 3: "deleted", 4: "empty"}
_PATH = re.compile(r"/(?:Biome|biome)/streams/(public|restricted)/([^/]+)/(?:local|remote/[^/]+)/([^/]+)$")


class SegbError(ValueError):
    pass


def _time(v: float) -> int | None:
    return from_cocoa(v) if 0 < v < 4e9 else None


def version(data: bytes) -> int | None:
    if data[:4] == b"SEGB" and len(data) >= 32:
        return 2
    if len(data) >= 56 and data[52:56] == b"SEGB":
        return 1
    return None


def segb1(data: bytes) -> Iterator[dict[str, Any]]:
    end = min(struct.unpack_from("<I", data, 0)[0], len(data))
    pos = 56
    while pos + 32 <= end:
        length, state, t1, t2, crc = struct.unpack_from("<iiddI", data, pos)
        if length < 0 or pos + 32 + length > len(data):
            raise SegbError(f"record at {pos} out of bounds (length {length})")
        if length == 0 and state == 0:
            break  # zero-filled tail of a preallocated file
        body = data[pos + 32 : pos + 32 + length]
        yield {"offset": pos, "state": STATES.get(state, f"unknown_{state}"), "time_ns": _time(t1),
               "time2_ns": _time(t2), "crc_ok": zlib.crc32(body) == crc, "data": body}
        pos += 32 + length
        pos += -pos % 8


def segb2(data: bytes) -> Iterator[dict[str, Any]]:
    count = struct.unpack_from("<i", data, 4)[0]
    if not 0 <= count <= MAX_RECORDS or 32 + 16 * count > len(data):
        raise SegbError(f"implausible entry count {count}")
    trailer = len(data) - 16 * count
    metas = sorted((struct.unpack_from("<iid", data, trailer + 16 * i) for i in range(count)), key=lambda m: m[0])
    pos = 32
    for end_rel, state, t in metas:
        end = 32 + end_rel
        if state not in STATES or state == 4:
            continue
        if end - pos < 8 or end > trailer:
            continue  # stale or zeroed trailer slot: its data is gone
        crc = struct.unpack_from("<I", data, pos)[0]
        body = data[pos + 8 : end]
        yield {"offset": pos, "state": STATES[state], "time_ns": _time(t), "crc_ok": zlib.crc32(body) == crc,
               "data": body}
        pos = end + (-end % 4)


def _varint(b: bytes, pos: int) -> tuple[int, int]:
    v = shift = 0
    while pos < len(b) and shift < 64:
        c = b[pos]
        v |= (c & 0x7F) << shift
        pos += 1
        if not c & 0x80:
            return v, pos
        shift += 7
    raise ValueError("bad varint")


def proto_strings(b: bytes, out: list[str], depth: int = 0) -> bool:
    """Collect printable strings from a schema-less protobuf; False if b is not valid protobuf."""
    if not b:
        return False
    pos, found, key = 0, [], 0
    try:
        while pos < len(b):
            key, pos = _varint(b, pos)
            wire = key & 7
            if wire == 0:
                _, pos = _varint(b, pos)
            elif wire in (1, 5):
                pos += 8 if wire == 1 else 4
            elif wire == 2:
                n, pos = _varint(b, pos)
                if pos + n > len(b):
                    return False
                found.append(b[pos : pos + n])
                pos += n
            else:
                return False
        if pos != len(b) or key >> 3 == 0:
            return False
    except ValueError:
        return False
    for chunk in found:
        try:
            s = chunk.decode("utf-8")
        except UnicodeDecodeError:
            s = ""
        if s and s.isprintable():  # printable text wins over a (coincidental) nested-message parse
            if len(out) < MAX_STRINGS:
                out.append(s[:500])
        elif depth < 8 and len(chunk) > 1:
            proto_strings(chunk, out, depth + 1)
    return True


def scan_biome(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str] | None = None) -> Iterator[Artifact]:
    for e in entries:
        m = _PATH.search(e.path)
        if m is None or e.kind != "file" or not e.allocated or e.size < 32:
            continue
        try:
            if e.size > MAX_FILE:
                raise OSError(f"Biome file larger than {MAX_FILE} bytes, skipped")
            data = fs.read(e.path, 0, e.size)
            v = version(data)
            if v is None:
                continue
            recs = list(segb1(data) if v == 1 else segb2(data))[:MAX_RECORDS]
        except (OSError, SegbError, struct.error) as exc:
            if errors is not None:
                errors.append(f"{e.path}: {exc}")
            continue
        for r in recs:
            body: bytes = r.pop("data")
            strings: list[str] = []
            proto_strings(body, strings)
            yield Artifact(MODULE, "biome_record", e.path, r["time_ns"],
                           {"severity": "info", "stream": m.group(2), "scope": m.group(1), "segb_version": v,
                            "size": len(body), "sha256": hashlib.sha256(body).hexdigest(), "strings": strings, **r})
