"""Epoch normalization. Everything is converted to int nanoseconds since Unix epoch (UTC)."""
from datetime import UTC, datetime, timedelta, tzinfo
from zoneinfo import ZoneInfo

NS = 1_000_000_000
COCOA_OFFSET_S = 978_307_200  # 2001-01-01 -> 1970-01-01
FILETIME_OFFSET_S = 11_644_473_600  # 1601-01-01 -> 1970-01-01
HFS_OFFSET_S = 2_082_844_800  # 1904-01-01 -> 1970-01-01
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def from_unix_s(v: int | float) -> int:
    return round(v * NS)


def from_unix_ms(v: int) -> int:
    return v * 1_000_000


def from_unix_us(v: int) -> int:
    """Also Firefox PRTime."""
    return v * 1_000


def from_cocoa(v: int | float) -> int:
    """Mac Absolute Time / CFAbsoluteTime: seconds since 2001-01-01 UTC."""
    return round(v * NS) + COCOA_OFFSET_S * NS


def from_cocoa_ns(v: int) -> int:
    return v + COCOA_OFFSET_S * NS


def from_filetime(v: int) -> int:
    """Windows FILETIME: 100 ns ticks since 1601-01-01 UTC."""
    return v * 100 - FILETIME_OFFSET_S * NS


def from_hfs(v: int) -> int:
    """HFS+ on-disk time: seconds since 1904-01-01 UTC."""
    return (v - HFS_OFFSET_S) * NS


def from_webkit_us(v: int) -> int:
    """Chrome/WebKit: microseconds since 1601-01-01 UTC."""
    return v * 1_000 - FILETIME_OFFSET_S * NS


def from_imessage(v: int | float) -> int:
    """chat.db 'date': Cocoa seconds (before High Sierra) or Cocoa nanoseconds (after)."""
    return from_cocoa_ns(int(v)) if abs(v) >= 100_000_000_000 else from_cocoa(v)


def to_iso(ns: int, tz: str | tzinfo | None = None) -> str:
    secs, rem = divmod(ns, NS)
    dt = _EPOCH + timedelta(seconds=secs)
    if tz is not None:
        zone = ZoneInfo(tz) if isinstance(tz, str) else tz
        dt = dt.astimezone(zone)
    off = dt.utcoffset() or timedelta(0)
    suffix = "Z" if tz is None or off == timedelta(0) and dt.tzinfo is UTC else _fmt_off(off)
    return f"{dt:%Y-%m-%dT%H:%M:%S}.{rem:09d}{suffix}"


def _fmt_off(off: timedelta) -> str:
    minutes = int(off.total_seconds() // 60)
    sign = "+" if minutes >= 0 else "-"
    h, m = divmod(abs(minutes), 60)
    return f"{sign}{h:02d}:{m:02d}"
