# FILE: src/analizator/artifacts/macos_firehose.py
"""Firehose chunks of tracev3 files (T-016d1): tracepoints and their argument items.

Layout follows mandiant/macos-UnifiedLogs (Apache-2.0, src/chunks/firehose/*) and the libyal
dtformats notes. Format strings live in uuidtext/dsc files and are resolved later (T-016d2):
an entry keeps the string reference (FormatRef) and the decoded arguments.
"""
import struct
from collections.abc import Iterator
from dataclasses import dataclass

RECORD_TYPES = {2: "activity", 3: "trace", 4: "log", 6: "signpost", 7: "loss"}
LOG_TYPES = {0x01: "Info", 0x02: "Debug", 0x03: "Useraction", 0x10: "Error", 0x11: "Fault",
             0x40: "ThreadSignpostEvent", 0x41: "ThreadSignpostStart", 0x42: "ThreadSignpostEnd",
             0x80: "ProcessSignpostEvent", 0x81: "ProcessSignpostStart", 0x82: "ProcessSignpostEnd",
             0xC0: "SystemSignpostEvent", 0xC1: "SystemSignpostStart", 0xC2: "SystemSignpostEnd"}
FORMATTERS = {0x2: "main_exe", 0x4: "shared_cache", 0x8: "absolute", 0xA: "uuid_relative",
              0xC: "large_shared_cache"}
F_CURRENT_AID, F_UNIQUE_PID, F_LARGE_OFFSET, F_PERSONA = 0x1, 0x10, 0x20, 0x40
F_PRIVATE, F_SUBSYSTEM, F_RULES, F_OVERSIZE, F_BACKTRACE = 0x100, 0x200, 0x400, 0x800, 0x1000
NO_PRIVATE = 0x1000
PRIVATE = "<private>"
_NUMBER, _PRECISION = {0x00, 0x02}, {0x10, 0x12}
_STRING, _BYTES = {0x20, 0x22, 0x40, 0x42}, {0x30, 0x32, 0xF2}
_PRIVATE_TYPES = {0x01, 0x05, 0x45, 0x85, 0x21, 0x25, 0x35, 0x81, 0xF1, 0x31, 0x41}
_PRIVATE_STRINGS = {0x21, 0x25, 0x41, 0x35, 0x31, 0x81, 0xF1}

Arg = int | str | bytes | None


@dataclass(frozen=True, slots=True)
class FormatRef:
    formatter: str
    offset: int  # format string reference, lower 32 bits (MSB = dynamic "%s")
    pc_id: int = 0
    large_offset: int = 0
    large_shared_cache: int = 0
    alt_index: int = 0
    uuid_relative: str = ""


@dataclass(frozen=True, slots=True)
class FirehoseEntry:
    record: str
    level: str
    flags: int
    thread: int
    ct: int  # Mach continuous time
    fmt: FormatRef
    subsystem_id: int | None = None
    args: tuple[Arg, ...] = ()


@dataclass(frozen=True, slots=True)
class FirehoseChunk:
    proc_id: tuple[int, int]
    base_ct: int
    entries: tuple[FirehoseEntry, ...]


def parse_chunk(data: bytes) -> FirehoseChunk:
    """data = firehose chunk payload (after the 16-byte chunk preamble)."""
    if len(data) < 32:
        raise ValueError("firehose chunk too short")
    first, second = struct.unpack_from("<QI", data, 0)
    pub_size, priv_voff = struct.unpack_from("<HH", data, 16)
    (base_ct,) = struct.unpack_from("<Q", data, 24)
    body = data[32:]
    pub_len = min(max(pub_size - 16, 0), len(body))
    private = body[pub_len:] if priv_voff != NO_PRIVATE else b""
    entries = tuple(_entries(body[:pub_len], base_ct, private, priv_voff))
    return FirehoseChunk((first, second), base_ct, entries)


def _entries(pub: bytes, base_ct: int, private: bytes, voff: int) -> Iterator[FirehoseEntry]:
    pos = 0
    while len(pub) - pos >= 24 and pub[pos] != 0:
        rtype, ltype, flags, fmt_off, thread, d_lo, d_hi, size = struct.unpack_from("<BBHIQIHH", pub, pos)
        body = pub[pos + 24:pos + 24 + size]
        if len(body) != size:
            return
        pos += 24 + size
        pad = -size % 8
        while pad and pos < len(pub) and pub[pos] == 0:
            pos, pad = pos + 1, pad - 1
        record = RECORD_TYPES.get(rtype, f"unknown_{rtype}")
        ct = base_ct + (d_lo | (d_hi << 32))
        level = LOG_TYPES.get(ltype, "Default")
        entry = None
        if rtype == 4:
            try:
                entry = _log_entry(record, level, flags, fmt_off, thread, ct, body, private, voff)
            except (struct.error, ValueError, IndexError):
                entry = None
        yield entry or FirehoseEntry(record, level, flags, thread, ct,
                                     FormatRef(FORMATTERS.get(flags & 0xE, "unknown"), fmt_off))


def _log_entry(record: str, level: str, flags: int, fmt_off: int, thread: int, ct: int,
               body: bytes, private: bytes, voff: int) -> FirehoseEntry:
    p = 8 if flags & F_CURRENT_AID else 0
    p += 4 if flags & F_PERSONA else 0
    priv_off = None
    if flags & F_PRIVATE:
        priv_off, _ = struct.unpack_from("<HH", body, p)
        p += 4
    (pc_id,) = struct.unpack_from("<I", body, p)
    fmt, p = _formatter(body, p + 4, flags, fmt_off, pc_id)
    sub = None
    if flags & F_SUBSYSTEM:
        (sub,) = struct.unpack_from("<H", body, p)
        p += 2
    p += 1 if flags & F_RULES else 0
    p += 4 if flags & F_OVERSIZE else 0
    args = _items(body[p:], flags, private, priv_off, voff)
    return FirehoseEntry(record, level, flags, thread, ct, fmt, sub, args)


def _formatter(b: bytes, p: int, flags: int, off: int, pc_id: int) -> tuple[FormatRef, int]:
    kind = flags & 0xE
    name = FORMATTERS.get(kind)
    if name is None:
        raise ValueError(f"unknown formatter {kind:#x}")
    large = 0
    if kind in (0x4, 0xC) and flags & F_LARGE_OFFSET:
        (large,) = struct.unpack_from("<H", b, p)
        p += 2
    if kind == 0xC:
        (lsc,) = struct.unpack_from("<H", b, p)
        return FormatRef(name, off, pc_id, large, large_shared_cache=lsc), p + 2
    if kind == 0x8:
        (alt,) = struct.unpack_from("<H", b, p)
        return FormatRef(name, off, pc_id, alt_index=alt), p + 2
    if kind == 0xA:
        if len(b) < p + 16:
            raise ValueError("truncated uuid")
        return FormatRef(name, off, pc_id, uuid_relative=b[p:p + 16].hex().upper()), p + 16
    return FormatRef(name, off, pc_id, large), p


def _items(b: bytes, flags: int, private: bytes, priv_off: int | None, voff: int) -> tuple[Arg, ...]:
    if len(b) < 2:
        return ()
    count, p = b[1], 2
    kinds: list[tuple[int, int]] = []  # (type, size) in order; numbers already decoded below
    values: list[Arg] = []
    for _ in range(count):
        t, n = b[p], b[p + 1]
        p += 2
        if t in _NUMBER:
            values.append(int.from_bytes(b[p:p + n], "little", signed=True) if n in (1, 2, 4, 8) else None)
            kinds.append((t, -1))
            p += n
        elif t in _PRECISION:
            p += n
        elif t in _STRING | _BYTES | _PRIVATE_TYPES:
            _, size = struct.unpack_from("<HH", b, p)
            p += 4
            kinds.append((t, size))
            values.append(None)
        else:
            p += n
    if flags & F_BACKTRACE or b[p:p + 3] == b"\x01\x00\x12":
        p = _skip_backtrace(b, p)
    return tuple(_fill(b, p, kinds, values, private, priv_off, voff))


def _skip_backtrace(b: bytes, p: int) -> int:
    n_uuid = b[p + 3]
    (n_off,) = struct.unpack_from("<H", b, p + 4)
    return p + 6 + 16 * n_uuid + 5 * n_off + (-n_off % 4)


def _fill(b: bytes, p: int, kinds: list[tuple[int, int]], values: list[Arg],
          private: bytes, priv_off: int | None, voff: int) -> list[Arg]:
    q = (priv_off - voff) if priv_off is not None and private and priv_off >= voff else None
    for i, (t, size) in enumerate(kinds):
        if size < 0:
            continue
        if t in _STRING | _BYTES:
            raw, p = b[p:p + size], p + size
            values[i] = raw if t in _BYTES else (None if size == 0 and t >= 0x40 else _text(raw))
            continue
        values[i] = PRIVATE
        if q is None or size in (0, 0x8000):
            continue
        if t in (0x31, 0x35):
            values[i], q = private[q:q + size], q + size
        elif t in _PRIVATE_STRINGS:
            n = size & 0x7FFF
            values[i], q = _text(private[q:q + n]), q + n
        elif t in (0x01, 0x05) and size in (1, 2, 4, 8):
            values[i], q = int.from_bytes(private[q:q + size], "little", signed=True), q + size
    return values


def _text(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("utf-8", "backslashreplace")
