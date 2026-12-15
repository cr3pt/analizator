# FILE: src/analizator/preview/innodb_types.py
"""Values of InnoDB fields (T-061a): stored bytes -> int / float / str / bytes for SQLite.

Integers are big-endian with the sign bit flipped, FLOAT/DOUBLE little-endian, DECIMAL in the
MySQL binary format, temporal types in the MySQL 5.6+ format (old 5.5 formats too). TIMESTAMP is
UTC. A value that does not fit its type comes back as `0x<hex>` text, never an exception.
"""
import struct
from collections.abc import Callable
from typing import Any

from analizator.preview.mysql_charsets import codec
from analizator.preview.mysql_json import to_text
from analizator.preview.mysql_schema import DIG2BYTES, INT_SIZES, Column


def _int(c: Column, b: bytes) -> int:
    v = int.from_bytes(b, "big")
    return v if c.unsigned else v - (1 << (8 * len(b) - 1))


def _real(_c: Column, b: bytes) -> float:
    return struct.unpack("<f" if len(b) == 4 else "<d", b)[0]


def _decimal(c: Column, b: bytes) -> str:
    ints, scale = c.length - c.scale, c.scale
    raw = bytearray(b)
    neg = not raw[0] & 0x80
    raw[0] ^= 0x80
    if neg:
        raw = bytearray(x ^ 0xFF for x in raw)
    pos, parts = 0, []

    def take(n: int, width: int) -> str:
        nonlocal pos
        v = int.from_bytes(raw[pos:pos + n], "big")
        pos += n
        return str(v).zfill(width)

    whole = take(DIG2BYTES[ints % 9], 0) if ints % 9 else ""
    whole += "".join(take(4, 9) for _ in range(ints // 9))
    parts.append(whole.lstrip("0") or "0")
    frac = "".join(take(4, 9) for _ in range(scale // 9))
    frac += take(DIG2BYTES[scale % 9], scale % 9) if scale % 9 else ""
    text = parts[0] + ("." + frac if scale else "")
    return "-" + text if neg and text.strip("0.") else text


def _frac(c: Column, b: bytes) -> str:
    if not c.scale or not b:
        return ""
    v = int.from_bytes(b, "big") * (10000, 100, 1)[(len(b) - 1)]
    return "." + str(v).zfill(6)[:c.scale]


def _datetime(c: Column, b: bytes) -> str:
    if c.type == "datetime_old":  # MySQL 5.5 DATETIME: YYYYMMDDhhmmss
        v = int.from_bytes(b, "big") - (1 << 63)
        d, t = divmod(v, 1000000)
        return f"{d // 10000:04d}-{d // 100 % 100:02d}-{d % 100:02d} {t // 10000:02d}:{t // 100 % 100:02d}:{t % 100:02d}"
    v = int.from_bytes(b[:5], "big") - 0x8000000000
    ymd, hms = v >> 17, v & 0x1FFFF
    ym, day = ymd >> 5, ymd & 31
    return (f"{ym // 13:04d}-{ym % 13:02d}-{day:02d} {hms >> 12:02d}:{(hms >> 6) & 63:02d}:{hms & 63:02d}"
            + _frac(c, b[5:]))


def _timestamp(c: Column, b: bytes) -> str:
    secs = int.from_bytes(b[:4], "big")
    if secs == 0:
        return "0000-00-00 00:00:00"
    days, rest = divmod(secs, 86400)
    y, m, d = _civil(days)
    return f"{y:04d}-{m:02d}-{d:02d} {rest // 3600:02d}:{rest // 60 % 60:02d}:{rest % 60:02d}{_frac(c, b[4:])}"


def _civil(days: int) -> tuple[int, int, int]:
    z = days + 719468
    era, doe = divmod(z, 146097)
    yoe = (doe - doe // 1460 + doe // 36524 - doe // 146096) // 365
    doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    mp = (5 * doy + 2) // 153
    d, m = doy - (153 * mp + 2) // 5 + 1, mp + 3 if mp < 10 else mp - 9
    return yoe + era * 400 + (m <= 2), m, d


def _time(c: Column, b: bytes) -> str:
    if c.type == "time_old":
        v = int.from_bytes(b, "big") - 0x800000
        sign, v = ("-" if v < 0 else ""), abs(v)
        return f"{sign}{v // 10000:02d}:{v // 100 % 100:02d}:{v % 100:02d}"
    n = len(b) - 3
    intpart = int.from_bytes(b[:3], "big") - 0x800000
    frac = int.from_bytes(b[3:], "big") if n else 0
    if n and intpart < 0 and frac:
        intpart += 1
        frac -= 1 << (8 * n)
    packed = (intpart << 24) + frac * (10000, 100, 1)[n - 1] if n else intpart << 24
    sign, packed = ("-" if packed < 0 else ""), abs(packed)
    hms, us = packed >> 24, packed & 0xFFFFFF
    text = f"{sign}{(hms >> 12) & 0x3FF:02d}:{(hms >> 6) & 63:02d}:{hms & 63:02d}"
    return text + ("." + str(us).zfill(6)[:c.scale] if c.scale else "")


def _date(_c: Column, b: bytes) -> str:
    v = int.from_bytes(b, "big") ^ 0x800000
    return f"{v >> 9:04d}-{(v >> 5) & 15:02d}-{v & 31:02d}"


def _year(_c: Column, b: bytes) -> int:
    return b[0] + 1900 if b[0] else 0


def _enum(c: Column, b: bytes) -> str | int:
    i = int.from_bytes(b, "big")
    return c.elements[i - 1] if 0 < i <= len(c.elements) else ("" if i == 0 else i)


def _set(c: Column, b: bytes) -> str:
    v = int.from_bytes(b, "big")
    return ",".join(e for i, e in enumerate(c.elements) if v >> i & 1)


def _string(c: Column, b: bytes) -> str | bytes:
    name = codec(c.charset)
    if not name:
        return b
    text = b.decode(name, "replace")
    return text.rstrip(" ") if c.type == "char" else text


def _json(c: Column, b: bytes) -> str | bytes:
    return to_text(b) if c.charset == "binary" else _string(c, b)


def _unknown(_c: Column, b: bytes) -> str | bytes:
    """Dropped MariaDB column: type unknown, text when it decodes as UTF-8."""
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        return b


def _bit(_c: Column, b: bytes) -> int:
    return int.from_bytes(b, "big")


DECODERS: dict[str, Callable[[Column, bytes], Any]] = {
    **{t: _int for t in INT_SIZES}, "float": _real, "double": _real, "decimal": _decimal,
    "datetime": _datetime, "timestamp": _timestamp, "time": _time, "date": _date, "year": _year,
    "datetime_old": _datetime, "time_old": _time, "timestamp_old": _timestamp, "enum": _enum, "set": _set, "bit": _bit, "json": _json, "dropped_var": _unknown,
    **{t: _string for t in ("char", "varchar", "text")},
}


def decode(c: Column, b: bytes) -> Any:
    """Python value of one complete field; bytes for binary strings, BLOBs and unknown types."""
    fn = DECODERS.get(c.type)
    if fn is None:
        return b
    try:
        return fn(c, b)
    except (ValueError, IndexError, struct.error, OverflowError):
        return "0x" + b.hex()
