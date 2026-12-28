# FILE: src/analizator/gui/datefilter.py
"""Qt-free date filter for the file browser and the timeline: before / after / between (T-063a).

A bound is literal ("15.12.2026", "15.12.2026 14:30", "2026-12-15 14:30:05") in the examiner's time
zone, or relative to a reference time, by default the acquisition of the disk image: "48h" and
"-48h" mean 48 hours before it, "+2d" two days after, "1d12h" a day and a half before, "image" the
reference itself. A literal day as "before" starts at 00:00, as "after" ends at 23:59:59.999999999;
"between" takes both whole days.
"""
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from zoneinfo import ZoneInfo

from analizator.timeutil import parse_rfc3339_ns

NS = 1_000_000_000
OPS = ("before", "after", "between")
# file rows: one ns key per field; "any" matches when one of them does
FILE_FIELDS = {"any": ("btime_ns", "mtime_ns", "atime_ns", "ctime_ns"), "created": ("btime_ns",),
               "modified": ("mtime_ns",), "accessed": ("atime_ns",), "changed": ("ctime_ns",)}
# timeline rows: one ts_ns, the field is a MACB letter
TIMELINE_FIELDS = {"any": "", "created": "B", "modified": "M", "accessed": "A", "changed": "C"}
REF_WORDS = {"image", "obraz", "ref", "0"}
_UNITS = {"s": 1, "sek": 1, "m": 60, "min": 60, "h": 3600, "g": 3600, "godz": 3600, "d": 86_400,
          "dni": 86_400, "w": 604_800, "t": 604_800, "tyg": 604_800}
_REL = re.compile(r"^([+-]?)\s*((?:\d{1,7}\s*[a-z]+\s*)+)$")
_PART = re.compile(r"(\d{1,7})\s*([a-z]+)")
_LITERAL = (("%d.%m.%Y %H:%M:%S", 1), ("%d.%m.%Y %H:%M", 60), ("%d.%m.%Y", 86_400),
            ("%Y-%m-%d %H:%M:%S", 1), ("%Y-%m-%d %H:%M", 60), ("%Y-%m-%d", 86_400),
            ("%d/%m/%Y %H:%M", 60), ("%d/%m/%Y", 86_400))
_CTIME = "%a %b %d %H:%M:%S %Y"  # libewf acquiry_date


class DateError(ValueError):
    pass


def _zone(tz: str | None) -> Any:
    return ZoneInfo(tz) if tz else UTC


def parse_relative(text: str) -> int | None:
    """Offset in ns from the reference ("48h" -> -48 h, "+2d" -> +2 d); None when not relative."""
    m = _REL.match(text.strip().lower())
    if not m:
        return None
    total = 0
    for num, unit in _PART.findall(m.group(2)):
        if unit not in _UNITS:
            raise DateError(f"unknown unit {unit!r}: use s, min, h, d or w")
        total += int(num) * _UNITS[unit]
    return total * NS if m.group(1) == "+" else -total * NS


def parse_when(text: str, tz: str | None = None, ref_ns: int | None = None,
               end: bool = False) -> int | None:
    """One bound in ns. RFC 3339 with an offset is exact for either endpoint."""
    if (exact := parse_rfc3339_ns(text.strip())) is not None:
        return exact
    text = " ".join(text.strip().replace("T", " ").split())
    if not text:
        return None
    offset = 0 if text.lower() in REF_WORDS else parse_relative(text)
    if offset is not None:
        if ref_ns is None:
            raise DateError("no reference time: set the image acquisition time first")
        return ref_ns + offset
    for fmt, span in _LITERAL:
        try:
            dt = datetime.strptime(text, fmt).replace(tzinfo=_zone(tz))
        except ValueError:
            continue
        ns = int(dt.timestamp()) * NS
        return ns + span * NS - 1 if end else ns
    raise DateError(f"bad date {text!r}: use DD.MM.YYYY [HH:MM], YYYY-MM-DD [HH:MM] or 48h / +2d / image")


def parse_ctime(text: str, tz: str | None = None) -> int | None:
    """libewf's "Thu Jul 22 15:33:18 2021" (local time of the acquiring host, read in tz)."""
    try:
        return int(datetime.strptime(" ".join(text.split()), _CTIME).replace(tzinfo=_zone(tz)).timestamp()) * NS
    except ValueError:
        return None


@dataclass(frozen=True, slots=True)
class DateRule:
    field: str  # a key of FILE_FIELDS / TIMELINE_FIELDS
    op: str  # before | after | between
    start: int | None  # ns; before uses stop, after uses start, between both
    stop: int | None

    def hit(self, ns: Any) -> bool:
        if type(ns) is not int:
            return False
        return (self.start is None or ns >= self.start) and (self.stop is None or ns <= self.stop)

    def files(self, row: dict[str, Any]) -> bool:
        return any(self.hit(row.get(k)) for k in FILE_FIELDS.get(self.field, FILE_FIELDS["any"]))

    def timeline(self, row: dict[str, Any]) -> bool:
        letter = TIMELINE_FIELDS.get(self.field, "")
        return self.hit(row.get("ts_ns")) and (not letter or letter in str(row.get("macb", "")))


def make_rule(field: str, op: str, first: str, second: str = "", tz: str | None = None,
              ref_ns: int | None = None) -> DateRule | None:
    """Rule from the bar's texts; None when no bound is given. Raises DateError on bad input."""
    if op not in OPS:
        raise DateError(f"unknown operator {op!r}")
    if op == "before":
        stop = parse_when(first, tz, ref_ns)
        return None if stop is None else DateRule(field, op, None, stop - 1)
    if op == "after":
        start = parse_when(first, tz, ref_ns, end=True)
        return None if start is None else DateRule(field, op, start + 1, None)
    lo, hi = parse_when(first, tz, ref_ns), parse_when(second, tz, ref_ns, end=True)
    if lo is None and hi is None:
        return None
    if lo is not None and hi is not None and lo > hi:
        lo, hi = parse_when(second, tz, ref_ns), parse_when(first, tz, ref_ns, end=True)
    return DateRule(field, op, lo, hi)


def image_reference(path: str, acquired: str = "", tz: str | None = None) -> tuple[int | None, str]:
    """(ns, source) of the default reference: the E01 acquisition date, else the image file's own
    birth time (macOS, Windows) or modification time on the host."""
    if acquired and (ns := parse_ctime(acquired, tz)) is not None:
        return ns, "acquisition"
    try:
        st = os.stat(path)
    except OSError:
        return None, ""
    seconds = getattr(st, "st_birthtime", None)  # macOS, BSD, Windows; not Linux
    birth = getattr(st, "st_birthtime_ns", None) or (int(seconds * NS) if seconds else None)
    return (birth, "file created") if birth else (st.st_mtime_ns, "file modified")

