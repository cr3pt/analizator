"""MACB filesystem timeline merged with artifact events; CSV/JSON export."""
import csv
import json
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from typing import IO

from analizator.contracts.types import Artifact, FileEntry
from analizator.timeutil import to_iso

_FIELDS = (("M", "mtime_ns"), ("A", "atime_ns"), ("C", "ctime_ns"), ("B", "btime_ns"))
_CSV_COLUMNS = ["timestamp", "macb", "source", "kind", "path", "detail"]
_DANGEROUS = ("=", "+", "-", "@", "\t", "\r")


@dataclass(frozen=True, slots=True)
class TimelineEvent:
    ts_ns: int
    source: str
    kind: str
    path: str
    macb: str = ""
    detail: str = ""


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
    return [
        TimelineEvent(
            a.timestamp_ns,
            a.module,
            a.kind,
            a.source_path,
            detail=json.dumps(a.data, sort_keys=True, ensure_ascii=False, default=str),
        )
        for a in artifacts
        if a.timestamp_ns is not None
    ]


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
        w.writerow([_safe(c) for c in row])


def to_json(events: Iterable[TimelineEvent], fp: IO[str], tz: str | None = None) -> None:
    rows = [{**asdict(e), "timestamp": to_iso(e.ts_ns, tz)} for e in events]
    json.dump(rows, fp, ensure_ascii=False, indent=1)
