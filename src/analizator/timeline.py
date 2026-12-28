"""MACB filesystem timeline merged with artifact events; CSV/JSON export."""
import csv
import json
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass
from typing import IO

from analizator.artifacts.evtx_file import OUTSIDE_DECLARED_CHUNKS
from analizator.contracts.types import Artifact, FileEntry
from analizator.timeutil import parse_rfc3339_ns, source_clock, source_precision_ns, to_iso

_FIELDS = (("M", "mtime_ns"), ("A", "atime_ns"), ("C", "ctime_ns"), ("B", "btime_ns"))
_CSV_COLUMNS = ["timestamp", "macb", "source", "kind", "path", "detail",
                "timestamp_utc", "source_time", "source_time_utc", "source_zone_status",
                "timestamp_basis", "timestamp_precision_ns", "source_precision_ns", "evtx_record_status"]
_TEXT_LOGS = {"linux.auth", "macos.auth", "linux.syslog", "macos.syslog"}
_SERVER_LOGS = {"server.iis", "server.apache", "server.nginx", "server.exchange"}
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
    timestamp_basis: str = "stored"
    timestamp_precision_ns: int | None = None
    source_precision_ns: int | None = None
    evtx_record_status: str | None = None


def evtx_record_status(module: object, kind: object, data: Mapping[str, object]) -> str | None:
    """Describe the reader's record location, not the authenticity of the event."""
    if (module, kind) != ("windows.evtx", "evtx_event"):
        return None
    recovered = data.get("recovered")
    if recovered is True:
        return OUTSIDE_DECLARED_CHUNKS if data.get("recovery_basis") == OUTSIDE_DECLARED_CHUNKS else "recovered"
    if recovered is False:
        return "active"
    return "unknown"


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


def clock_basis(module: str, kind: str, ns: int | None,
                data: Mapping[str, object]) -> tuple[str, int | None, int | None]:
    raw = data.get("source_time")
    source_precision = source_precision_ns(raw)
    if module in _TEXT_LOGS and data.get("source_precision_ns") == 10**9 and isinstance(raw, str):
        source_precision = 10**9  # Classic syslog retained to whole seconds, regardless of zone.
    if ns is None:
        return "missing", None, source_precision
    if (module, kind) == ("windows.evtx", "evtx_event"):
        basis = data.get("timestamp_basis")
        if basis == "evtx_time_created":
            return "evtx_time_created", 100, source_precision
        if basis == "evtx_record_header":
            return "evtx_record_header", 100, source_precision
        return "evtx_unspecified", 100, source_precision
    target = data.get("artifact_id")
    if module == "detect.external" and type(target) is int and target > 0:
        return "linked_evtx", None, source_precision
    if (module in _TEXT_LOGS or module in _SERVER_LOGS) and isinstance(raw, str) and parse_rfc3339_ns(raw) == ns:
        return "source_clock", source_precision, source_precision
    return "stored", None, source_precision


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
            out.append(TimelineEvent(ts, "fs", "macb", e.path, macb, timestamp_basis="filesystem_metadata"))
    return out


def from_artifacts(artifacts: Iterable[Artifact]) -> list[TimelineEvent]:
    out = []
    for a in artifacts:
        stamp, raw = artifact_clock(a.module, a.timestamp_ns, a.data)
        if stamp is not None:
            basis, precision, source_precision = clock_basis(a.module, a.kind, stamp, a.data)
            out.append(TimelineEvent(
                stamp, a.module, a.kind, a.source_path,
                detail=json.dumps(a.data, sort_keys=True, ensure_ascii=False, default=str),
                source_time=raw if isinstance(raw, str) else None, timestamp_basis=basis,
                timestamp_precision_ns=precision, source_precision_ns=source_precision,
                evtx_record_status=evtx_record_status(a.module, a.kind, a.data),
            ))
    return out


def build(entries: Iterable[FileEntry], artifacts: Iterable[Artifact]) -> list[TimelineEvent]:
    events = from_entries(entries) + from_artifacts(artifacts)
    return sorted(events, key=lambda e: (e.ts_ns, e.path, e.source, e.kind, e.macb, e.detail))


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
        row.extend((e.timestamp_basis, str(e.timestamp_precision_ns or ""), str(e.source_precision_ns or "")))
        row.append(e.evtx_record_status or "")
        w.writerow([_safe(c) for c in row])


def to_json(events: Iterable[TimelineEvent], fp: IO[str], tz: str | None = None) -> None:
    rows = [{**asdict(e), "timestamp": to_iso(e.ts_ns, tz), **clock_columns(e.ts_ns, e.source_time)} for e in events]
    json.dump(rows, fp, ensure_ascii=False, indent=1)
