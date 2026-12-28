"""Read IIS W3C site access logs from evidence without retaining credentials."""

from __future__ import annotations

import calendar
import datetime as dt
import ipaddress
import re
from collections.abc import Iterable, Iterator
from typing import TYPE_CHECKING

from analizator.contracts.types import Artifact, FileEntry
from analizator.plugins.standard.log_lines import iter_lines

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MODULE = "server.iis"
MAX_EVENTS = 25_000
_SITE = re.compile(r"W3SVC([0-9]{1,10})", re.IGNORECASE | re.ASCII)
_FILENAME = re.compile(r"[^:/\\]+\.log(?:\.(?:gz|bz2))?", re.IGNORECASE | re.ASCII)
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_TIME = re.compile(r"[0-9]{2}:[0-9]{2}:[0-9]{2}")
_METHOD = re.compile(r"[A-Z][A-Z0-9-]{0,31}")
_DECIMAL = re.compile(r"[0-9]{1,19}")
_FIELD = re.compile(r"[a-z0-9_().-]{1,128}")
_NUMERIC_FIELDS = {
    "s-port": "server_port",
    "sc-status": "status",
    "sc-substatus": "substatus",
    "sc-win32-status": "win32_status",
    "sc-bytes": "bytes_sent",
    "cs-bytes": "bytes_received",
    "time-taken": "time_taken_ms",
}
_KNOWN_FIELDS = frozenset({
    "date", "time", "c-ip", "s-ip", "cs-method", "cs-uri-stem", *_NUMERIC_FIELDS,
})


def _site_id(path: str) -> str | None:
    parts = path.replace("\\", "/").split("/")
    if len(parts) < 3 or parts[-3].casefold() != "logfiles":
        return None
    site = _SITE.fullmatch(parts[-2])
    if site is None or not _FILENAME.fullmatch(parts[-1]):
        return None
    return site[1]


def is_iis_log(entry: FileEntry) -> bool:
    """Select regular, allocated site logs by location, not host filesystem."""
    return entry.allocated and entry.kind == "file" and _site_id(entry.path) is not None


def _timestamp(date: str, time: str) -> tuple[int, str] | None:
    if not (_DATE.fullmatch(date) and _TIME.fullmatch(time)):
        return None
    try:
        value = dt.datetime.fromisoformat(f"{date}T{time}")
    except ValueError:
        return None
    # IIS W3C record time is UTC even when log rollover uses local time.
    timestamp_ns = calendar.timegm(value.utctimetuple()) * 1_000_000_000
    if not -(2**63) <= timestamp_ns < 2**63:
        return None
    return timestamp_ns, f"{date}T{time}Z"


def _event(
    entry: FileEntry, site_id: str, number: int, columns: dict[str, str],
) -> Artifact | None:
    timestamp = _timestamp(columns.get("date", ""), columns.get("time", ""))
    if timestamp is None:
        return None
    timestamp_ns, source_time = timestamp
    data: dict[str, str | int] = {"severity": "info", "line": number, "site_id": site_id, "source_time": source_time}
    for field, key in (("c-ip", "client_ip"), ("s-ip", "server_ip")):
        val = columns.get(field, "")
        if len(val) <= 64 and "%" not in val:
            try:
                data[key] = str(ipaddress.ip_address(val))
            except ValueError:
                pass
    method = columns.get("cs-method", "")
    if _METHOD.fullmatch(method):
        data["method"] = method
    # Never retain cs-uri-query, cookies, usernames, Authorization, Referer,
    # raw records or custom columns. Remove query/fragment if present in stem.
    stem = re.split(r"[?#]", columns.get("cs-uri-stem", ""), maxsplit=1)[0]
    if stem.startswith("/") and not stem.startswith("//") and stem.isascii() and stem.isprintable():
        data["uri_stem"] = stem[:512]
    for field, key in _NUMERIC_FIELDS.items():
        val = columns.get(field, "")
        if _DECIMAL.fullmatch(val):
            number_value = int(val)
            if field == "sc-status" and not 100 <= number_value <= 599:
                continue
            data[key] = number_value
    return Artifact(MODULE, "iis_access_log", entry.path, timestamp_ns, data)


def scan(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    for entry in entries:
        if not is_iis_log(entry):
            continue
        site_id = _site_id(entry.path)
        assert site_id is not None
        fields: list[str] = []
        active: tuple[tuple[int, str], ...] = ()
        count = bad_rows = 0
        saw_schema = False
        for number, line in iter_lines(fs, entry, errors):
            if line.casefold().startswith("#fields:"):
                fields = line[8:].lower().split()
                active = ()
                if (len(fields) > 128 or len(fields) != len(set(fields))
                        or not all(_FIELD.fullmatch(field) for field in fields)
                        or not {"date", "time"} <= set(fields)):
                    fields = []
                else:
                    active = tuple((i, field) for i, field in enumerate(fields) if field in _KNOWN_FIELDS)
                    saw_schema = True
                continue
            if line.startswith("#") or not line.strip():
                continue
            vals = line.split()
            if not fields or len(vals) != len(fields):
                bad_rows += 1
                continue
            artifact = _event(entry, site_id, number, {field: vals[i] for i, field in active})
            if artifact is None:
                bad_rows += 1
                continue
            if count >= MAX_EVENTS:
                errors.append(f"{MODULE}: {entry.path[:400]}: limit {MAX_EVENTS} zapisanych zdarzeń")
                break
            count += 1
            yield artifact
        if bad_rows and not saw_schema:
            errors.append(f"{MODULE}: {entry.path[:400]}: brak obsługiwanej deklaracji W3C #Fields")
        elif bad_rows:
            errors.append(f"{MODULE}: {entry.path[:400]}: pominięto {bad_rows} niepoprawnych wierszy W3C")
