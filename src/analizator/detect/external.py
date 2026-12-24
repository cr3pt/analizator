"""Read external detection exports as data. Never execute embedded SQL or rules."""
import hashlib
import json
from collections.abc import Iterable, Iterator
from typing import Any
from uuid import UUID

from analizator.contracts.types import Artifact

MAX_BYTES = 16 * 1024 * 1024
KIND = "external_detection"
Record = dict[str, Any]
Locator = tuple[str, str, int, int]
CHANNELS = {"sec": "security", "sys": "system", "app": "application",
            "sysmon": "microsoft-windows-sysmon/operational"}


def _str(value: object) -> str:
    return value.strip()[:512] if isinstance(value, str) else ""


def _object(x: object) -> Record:
    return x if isinstance(x, dict) else {}


def _locator(d: Record) -> Locator | None:
    host, channel = _str(d.get("Computer")).casefold(), _str(d.get("Channel")).casefold()
    eid, record = str(d.get("EventID")), str(d.get("EventRecordID", d.get("RecordID")))
    if not host or not channel or not all(v.isdecimal() and len(v) <= 20 for v in (eid, record)):
        return None
    return host, CHANNELS.get(channel, channel), int(eid), int(record)


def event_locator(data: Record) -> Locator | None:
    """Translate a stored EVTX artifact using the same rules as external import."""
    return _locator({"Computer": data.get("computer"), "Channel": data.get("channel"),
                     "EventID": data.get("event_id"), "RecordID": data.get("record_id")})


def _events(engine: str, row: Record) -> Iterator[tuple[str, str, str, Record]]:
    if engine == "hayabusa":
        yield _str(row.get("RuleTitle")), _str(row.get("RuleID")), _str(row.get("Level")), row
    elif engine == "chainsaw":
        doc = _object(row.get("document"))
        if row.get("kind") == "individual" and doc:
            event = _object(_object(doc.get("data")).get("Event"))
            yield _str(row.get("name")), _str(row.get("id")), _str(row.get("level")), _object(event.get("System"))
    elif engine == "zircolite" and isinstance(row.get("matches"), list):
        for match in row["matches"]:
            if isinstance(match, dict):
                yield _str(row.get("title")), _str(row.get("id")), _str(row.get("rule_level")), match


def _records(raw: bytes) -> Iterator[Record]:
    if len(raw) > MAX_BYTES:
        raise ValueError("export exceeds 16 MiB")
    text = raw.decode("utf-8-sig").strip()
    try:
        if text.startswith("["):
            for item in json.loads(text):
                yield _object(item)
        else:
            for line in text.split("\n"):
                if line.strip():
                    yield _object(json.loads(line))
    except RecursionError as exc:
        raise ValueError("excessive JSON nesting") from exc


def parse(engine: str, raw: bytes, rows: Iterable[Record], source: str) -> tuple[list[Artifact], int]:
    digest = hashlib.sha256(raw).hexdigest()
    pending = []
    index: dict[Locator, tuple[int, int | None] | None] = {}
    skipped = 0
    for i, row in enumerate(_records(raw)):
        accepted = False
        for j, (title, rule, level, event) in enumerate(_events(engine, row)):
            if not title or not event:
                continue
            accepted = True
            locator = _locator(event)
            if locator:
                index[locator] = None
            pending.append((i, j, title, rule, level, locator, _str(event.get("Timestamp") or
                            event.get("SystemTime") or row.get("timestamp")), _str(event.get("Computer"))))
            if len(pending) > 50000:
                raise ValueError("more than 50000 detections in one export")
        if not accepted:
            skipped += 1
    if not pending:
        raise ValueError("no supported detections for the selected engine")
    seen: set[Locator] = set()
    if index:
        for r in rows:
            d = r["data"]
            key = event_locator(d)
            if key and key in index and not d.get("recovered"):
                index[key] = None if key in seen else (r["id"], r["timestamp_ns"])
                seen.add(key)
    out = []
    for i, j, title, rule, level, locator, timestamp, host in pending:
        link = index.get(locator) if locator else None
        severity = {"critical": "high", "crit": "high", "high": "high", "med": "medium",
                    "medium": "medium", "low": "low"}.get(level.casefold(), "info")
        data: Record = {"engine": engine, "title": title, "rule_id": rule, "severity": severity,
                        "level": level, "computer": host, "source_time": timestamp, "locator": locator,
                        "sha256": digest, "row": i + 1, "match": j + 1, "key": f"{engine}:{digest}:{i}:{j}"}
        if link:
            data["artifact_id"] = link[0]
            try:
                data["group_key"] = f"{UUID(rule)}:{link[0]}"
            except ValueError:
                pass
        out.append(Artifact("detect.external", KIND, source, link[1] if link else None, data))
    return out, skipped
