"""MACB filesystem timeline merged with artifact events; CSV/JSON export."""
import csv
import json
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass
from typing import IO

from analizator.contracts.types import Artifact, FileEntry
from analizator.timeutil import source_clock, to_iso

_FIELDS = (("M", "mtime_ns"), ("A", "atime_ns"), ("C", "ctime_ns"), ("B", "btime_ns"))
_CSV_COLUMNS = ["timestamp", "macb", "source", "kind", "path", "detail",
                "timestamp_utc", "source_time", "source_time_utc", "source_zone_status"]
_TEXT_LOGS = {"linux.auth", "macos.auth", "linux.syslog", "macos.syslog"}
_DANGEROUS = ("=", "+", "-", "@", "\t", "\r")


@dataclass(frozen=True, slots=True)
class TimelineEvent:
    ts_ns: int
    source: str
    kind: str
    path: str
    macb: str = ""
    detail: str = ""
    source_time: str | None = None


def artifact_clock(module: str, ns: int | None, data: Mapping[str, object]) -> tuple[int | None, object]:
    raw = data.get("source_time")
    if module in _TEXT_LOGS and not isinstance(raw, str):
        # Older text logs did not retain the offset and may have assumed UTC.
        return None, None
    return ns, raw


def clock_columns(ns: int | None, raw: object) -> dict[str, str | None]:
    text, converted, status = source_clock(raw)
    return {"timestamp_utc": to_iso(ns) if ns is not None else None, "source_time": text,
            "source_time_utc": converted, "source_zone_status": status}


def from_entries(entries: Iterable[FileEntry]) -> list[TimelineEvent]:
    out: list[TimelineEvent] = []
    for e in entries:
        stamps: dict[int, list[str]] = {}
        for letter, attr in _FIELDS:
            ts = getattr(e, attr)
            if ts is not None:
                stamps.setdefault(ts, []).append(letter)
        for ts, letters in stamps.items():
            macb = "".join(c if c in letters else "." for c, _ in _FIELDS)
            out.append(TimelineEvent(ts, "fs", "macb", e.path, macb))
    return out


def from_artifacts(artifacts: Iterable[Artifact]) -> list[TimelineEvent]:
    out = []
    for a in artifacts:
        stamp, raw = artifact_clock(a.module, a.timestamp_ns, a.data)
        if stamp is not None:
            out.append(TimelineEvent(
                stamp, a.module, a.kind, a.source_path,
                detail=json.dumps(a.data, sort_keys=True, ensure_ascii=False, default=str),
                source_time=raw if isinstance(raw, str) else None,
            ))
    return out


def build(entries: Iterable[FileEntry], artifacts: Iterable[Artifact]) -> list[TimelineEvent]:
    events = from_entries(entries) + from_artifacts(artifacts)
    return sorted(events, key=lambda e: (e.ts_ns, e.path, e.source, e.kind))


def safe_cell(cell: str) -> str:
    """Spreadsheet-safe CSV cell: a leading formula character is quoted with an apostrophe."""
    return "'" + cell if cell.startswith(_DANGEROUS) else cell


_safe = safe_cell


def to_csv(events: Iterable[TimelineEvent], fp: IO[str], tz: str | None = None) -> None:
    w = csv.writer(fp, lineterminator="\n")
    w.writerow(_CSV_COLUMNS)
    for e in events:
        row = [to_iso(e.ts_ns, tz), e.macb, e.source, e.kind, e.path, e.detail]
        row.extend(value or "" for value in clock_columns(e.ts_ns, e.source_time).values())
        w.writerow([_safe(c) for c in row])


def to_json(events: Iterable[TimelineEvent], fp: IO[str], tz: str | None = None) -> None:
    rows = [{**asdict(e), "timestamp": to_iso(e.ts_ns, tz), **clock_columns(e.ts_ns, e.source_time)} for e in events]
    json.dump(rows, fp, ensure_ascii=False, indent=1)
