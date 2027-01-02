# FILE: src/analizator/carve.py
"""Signature carving (T-033b): JPEG, PNG, GIF, PDF and ZIP inside byte ranges of a partition.

Runs in the worker over hostile data. A file is carved only when both its header and a valid
end (footer, PNG IEND chunk, ZIP end-of-central-directory) lie inside the same range and within
the type's size limit; after a hit, scanning resumes past its end (no nested thumbnails).
Output uses the recover_data stream of recover.py with path "carved/<type>@<offset>".
"""
import base64
import re
from collections.abc import Callable, Iterator
from typing import Any

from analizator.contracts.types import Artifact
from analizator.native_core import kernel
from analizator.recover import CHUNK, KIND, META_MODULE

_carve_end = kernel("carve_end")

_carve_start = kernel("carve_start")
_carve_start_at = kernel("carve_start_at")

WINDOW = 4 << 20
MAX_HITS = 100_000
Read = Callable[[int, int], bytes]


def _footer(marker: bytes, extra: int = 0) -> Callable[[bytes], int | None]:
    def end(buf: bytes) -> int | None:
        i = buf.find(marker, 1)
        return None if i < 0 else i + len(marker) + extra
    return end


def _png_end(buf: bytes) -> int | None:
    if _carve_end and type(buf) is bytes:
        return _carve_end(buf, True)
    pos = 8
    while pos + 12 <= len(buf):
        n = int.from_bytes(buf[pos:pos + 4], "big")
        ctype = buf[pos + 4:pos + 8]
        if not ctype.isalpha():
            return None
        pos += 12 + n
        if ctype == b"IEND":
            return pos if pos <= len(buf) else None
    return None


def _zip_end(buf: bytes) -> int | None:
    if _carve_end and type(buf) is bytes:
        return _carve_end(buf, False)
    i = buf.find(b"PK\x05\x06")
    if i < 0 or i + 22 > len(buf):
        return None
    end = i + 22 + int.from_bytes(buf[i + 20:i + 22], "little")
    return end if end <= len(buf) else None


# Build both search paths from the same literal prefixes.
_PREFIXES = {"jpeg": b"\xff\xd8\xff", "png": b"\x89PNG\r\n\x1a\n", "gif": b"GIF8",
             "pdf": b"%PDF-1.", "zip": b"PK\x03\x04"}


# type -> (header regex, end finder, max size)
TYPES: dict[str, tuple[bytes, Callable[[bytes], int | None], int]] = {
    "jpeg": (re.escape(_PREFIXES["jpeg"]) + rb"[\xdb\xe0-\xef\xfe]", _footer(b"\xff\xd9"), 20 << 20),
    "png": (re.escape(_PREFIXES["png"]), _png_end, 50 << 20),
    "gif": (re.escape(_PREFIXES["gif"]) + rb"[79]a", _footer(b"\x00\x3b"), 20 << 20),
    "pdf": (re.escape(_PREFIXES["pdf"]) + rb"[0-9]", _footer(b"%%EOF"), 50 << 20),
    "zip": (re.escape(_PREFIXES["zip"]), _zip_end, 100 << 20),
}


# Only prefilter the built-in expressions. The regex still validates the full header.
_HEADERS = {name: TYPES[name][0] for name in _PREFIXES}


def header_regex(types: list[str]) -> re.Pattern[bytes]:
    unknown = set(types) - set(TYPES)
    if unknown or not types:
        raise ValueError(f"carve types must be a non-empty subset of {sorted(TYPES)}")
    return re.compile(b"|".join(b"(?P<%s>%s)" % (t.encode(), TYPES[t][0]) for t in types))


def carve_range(read: Read, start: int, end: int, types: list[str]) -> Iterator[tuple[str, int, int]]:
    """(type, absolute offset, length) of carved files inside [start, end)."""
    named = header_regex(types)
    # Ungrouped alternatives let re skip bytes outside the set of header initials.
    # Only pay for named captures at an actual candidate.
    rx = named if len(types) == 1 else re.compile(b"|".join(TYPES[t][0] for t in types))
    prefixes = b""
    if _carve_start and len(types) > 1 and all(_HEADERS.get(t) == TYPES[t][0] for t in types):
        prefixes = b"".join(_PREFIXES[t][:3] for t in types)
    pos = start
    while pos < end:
        win = read(pos, min(WINDOW, end - pos))
        if not win:
            return
        # Keep the window across hits, including false positives. Only retry
        # the unconsumed suffix where a header can straddle the next read.
        base = pos
        stop = base + len(win)
        while pos < stop:
            lower = pos - base
            if prefixes and type(win) is bytes and len(win) - lower >= 4096:
                if _carve_start_at:
                    lower = _carve_start_at(win, prefixes, lower)
                elif lower == 0:
                    lower = _carve_start(win, prefixes)
            m = rx.search(win, lower)
            if m is None:
                if stop == end:
                    return
                pos = max(base + 1, pos, stop - 15)
                break
            if rx is not named:
                m = named.match(win, m.start())
                assert m is not None  # same alternatives in the same order
            kind, hit = str(m.lastgroup), base + m.start()
            n = _find_end(read, kind, hit, min(TYPES[kind][2], end - hit), win, hit - base)
            if n is None:
                pos = hit + 1
                continue
            yield kind, hit, n
            pos = hit + n


def _find_end(read: Read, kind: str, hit: int, limit: int, win: bytes, offset: int) -> int | None:
    """Grow the buffer (64 KiB, x4 ...) so false headers rarely cost a full max-size read."""
    size = 64 << 10
    while True:
        length = min(size, limit)
        buf = win[offset:offset + length] if offset + length <= len(win) else read(hit, length)
        n = TYPES[kind][1](buf)
        del buf  # Release the previous probe before growing it.
        if n is not None or size >= limit:
            return n
        size *= 4


def carve_messages(read: Read, ranges: list[tuple[int, int]], types: list[str],
                   errors: list[str]) -> Iterator[Artifact]:
    seq = 0
    for a, b in ranges:
        for kind, off, n in carve_range(read, a, b, types):
            seq += 1
            if seq > MAX_HITS:
                errors.append(f"carve: limit of {MAX_HITS} files reached")
                return
            path = f"carved/{kind}@{off}"
            for i in range(0, n, CHUNK):
                data = read(off + i, min(CHUNK, n - i))
                yield _msg(seq, path, i, data, False)
            yield _msg(seq, path, n, b"", True, size=n)


def _msg(seq: int, path: str, off: int, data: bytes, last: bool, **kw: Any) -> Artifact:
    return Artifact(META_MODULE, KIND, path, None,
                    {"seq": seq, "inode": 0, "offset": off, "b64": base64.b64encode(data).decode("ascii"),
                     "last": last, **kw})
