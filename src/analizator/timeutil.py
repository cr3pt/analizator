"""Epoch normalization. Everything is converted to int nanoseconds since Unix epoch (UTC)."""
import re
from datetime import UTC, datetime, timedelta, tzinfo
from zoneinfo import ZoneInfo

NS = 1_000_000_000
COCOA_OFFSET_S = 978_307_200  # 2001-01-01 -> 1970-01-01
FILETIME_OFFSET_S = 11_644_473_600  # 1601-01-01 -> 1970-01-01
HFS_OFFSET_S = 2_082_844_800  # 1904-01-01 -> 1970-01-01
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_WALL_CLOCK = r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.([0-9]{1,9}))?"
_OFFSET = r"(Z|[+-]\d{2}:\d{2})"
_RFC3339 = re.compile(_WALL_CLOCK + _OFFSET, re.ASCII)
_CLOCK_PRECISION = re.compile(_WALL_CLOCK + _OFFSET + "?", re.ASCII)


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


def parse_rfc3339_ns(stamp: str) -> int | None:
    """Parse an explicit, recognized offset without truncating nanoseconds."""
    match = _RFC3339.fullmatch(stamp)
    if not match:
        return None
    wall, fraction, zone = match.groups()
    if zone != "Z" and (int(zone[1:3]) >= 24 or int(zone[4:]) >= 60 or zone == "-00:00"):
        return None
    try:
        elapsed = datetime.fromisoformat(wall + zone) - _EPOCH
    except (ValueError, OverflowError):
        return None
    return (elapsed.days * 86400 + elapsed.seconds) * NS + int((fraction or "").ljust(9, "0"))


def source_clock(raw: object) -> tuple[str | None, str | None, str]:
    """Original text, its independently normalized UTC value, and source offset status."""
    if not isinstance(raw, str) or not raw.strip():
        return None, None, "not_recorded"
    stamp = parse_rfc3339_ns(raw.strip())
    if stamp is not None:
        try:
            return raw, to_iso(stamp), "explicit_offset"
        except OverflowError:
            pass
    return raw, None, "unknown"


def source_precision_ns(raw: object) -> int | None:
    """Resolution of the original text's representation, not accuracy of its clock."""
    match = _CLOCK_PRECISION.fullmatch(raw.strip()) if isinstance(raw, str) else None
    if not match:
        return None
    wall, fraction, _ = match.groups()
    try:
        datetime.fromisoformat(wall)
    except ValueError:
        return None
    return 10 ** (9 - len(fraction or ""))
