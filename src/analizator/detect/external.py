"""Read external detection exports as data. Never execute embedded SQL or rules."""
import hashlib
import json
import re
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from analizator.contracts.types import Artifact
from analizator.timeutil import NS

MAX_BYTES = 16 * 1024 * 1024
KIND = "external_detection"
LINK_KIND = "external_detection_link"
# Versions refer to the semantics of our importer, not the generating tool.
PARSER_VERSIONS = {"hayabusa": 1, "chainsaw": 1, "zircolite": 1}
Record = dict[str, Any]
Locator = tuple[str, str, int, int]
IncrementalKey = tuple[str, int, Locator, int, str, str]  # rule, case ID, event, time, kind, level
Lookup = tuple[Locator, int | None]  # None selects the legacy lookup without a timestamp.
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_RFC3339 = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.([0-9]{1,9}))?(Z|[+-]\d{2}:\d{2})", re.ASCII)
CHANNELS = {"sec": "security", "sys": "system", "app": "application",
            "sysmon": "microsoft-windows-sysmon/operational"}


def _str(value: object) -> str:
    return value.strip()[:512] if isinstance(value, str) else ""


def _object(x: object) -> Record:
    return x if isinstance(x, dict) else {}


def _locator(d: Record) -> Locator | None:
    raw_host, raw_channel = d.get("Computer"), d.get("Channel")
    if not all(isinstance(value, str) and len(value.strip()) <= 512 for value in (raw_host, raw_channel)):
        return None  # Display strings may be shortened, but identity fields must not be.
    host, channel = _str(raw_host).casefold(), _str(raw_channel).casefold()
    eid, record = str(d.get("EventID")), str(d.get("EventRecordID", d.get("RecordID")))
    if not host or not channel or not all(v.isdecimal() and len(v) <= 20 for v in (eid, record)):
        return None
    return host, CHANNELS.get(channel, channel), int(eid), int(record)


def event_locator(data: Record) -> Locator | None:
    """Translate a stored EVTX artifact using the same rules as external import."""
    return _locator({"Computer": data.get("computer"), "Channel": data.get("channel"),
                     "EventID": data.get("event_id"), "RecordID": data.get("record_id")})


@dataclass(frozen=True, slots=True)
class Hit:
    title: str
    rule: str
    level: str
    event: Record
    source_time: str
    aggregate: bool = False
    document_path: str = ""
    correlation_summary: Record | None = None
    correlation_evidence: list[object] | None = None
    member_source: Record | None = None


def _hit(row: Record, title: str, rule: str, level: str, event: Record) -> Hit:
    stamp = _str(event.get("Timestamp") or event.get("SystemTime") or row.get("timestamp"))
    return Hit(_str(row.get(title)), _str(row.get(rule)), _str(row.get(level)), event, stamp)


def _chainsaw_system(doc: Record) -> Record:
    return _object(_object(_object(doc.get("data")).get("Event")).get("System"))


def _events(engine: str, row: Record, grouped_json: bool) -> Iterator[Hit | None]:
    if engine == "hayabusa":
        yield _hit(row, "RuleTitle", "RuleID", "Level", row)
    elif engine == "chainsaw":
        kind = row.get("kind")
        if kind == "individual" and (doc := _object(row.get("document"))):
            yield _hit(row, "name", "id", "level", _chainsaw_system(doc))
        elif kind == "aggregate" and isinstance(row.get("documents"), list):
            title, rule, level = (_str(row.get(k)) for k in ("name", "id", "level"))
            for entry in row["documents"]:
                doc = _object(entry)
                event = _chainsaw_system(doc) if doc.get("kind") == "evtx" else {}
                stamp = _str(_object(event.get("TimeCreated_attributes")).get("SystemTime"))
                # Yield a placeholder for invalid members to preserve their original positions.
                yield Hit(title, rule, level, event, stamp, True, _str(doc.get("path")))
    elif engine == "zircolite" and isinstance(row.get("matches"), list):
        for match in row["matches"]:
            if not isinstance(match, dict):
                continue
            rule_is_alert = row.get("result_type") == "correlation"
            match_is_alert = match.get("result_type") == "correlation"
            if not (rule_is_alert or match_is_alert):
                yield _hit(row, "title", "id", "rule_level", match)
                continue
            alert_id = _str(match.get("alert_id"))
            if not (grouped_json and rule_is_alert and match_is_alert and alert_id):
                # Do not let partial markers become events or shift later positions.
                yield None
                continue
            summary: Record = {"alert_id": alert_id}
            count = match.get("event_count")
            if type(count) is int and 0 <= count <= 2**63 - 1:
                summary["reported_event_count"] = count
            evidence = match.get("evidence")
            yield Hit(_str(row.get("title")), _str(row.get("id")), _str(row.get("rule_level")), {},
                      _str(match.get("SystemTime")), correlation_summary=summary,
                      correlation_evidence=evidence if isinstance(evidence, list) else None)


def _with_members(hit: Hit) -> Iterator[tuple[int | None, Hit]]:
    yield None, hit
    for index, entry in enumerate(hit.correlation_evidence or (), start=1):
        wrapper = _object(entry)
        event = _object(wrapper.get("event"))
        if not event:
            continue
        source = {"event_id": _str(wrapper.get("event_id")), "source_table": _str(wrapper.get("source_table")),
                  "original_logfile": _str(event.get("OriginalLogfile"))}
        yield index, Hit(hit.title, hit.rule, hit.level, event, _str(event.get("SystemTime")), member_source=source)


def _nanoseconds(stamp: str) -> int | None:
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


def _lookup(locator: Locator | None, hit: Hit) -> Lookup | None:
    if locator is None:
        return None
    if not (hit.aggregate or hit.member_source is not None):
        return locator, None
    stamp = _nanoseconds(hit.source_time)
    return (locator, stamp) if stamp is not None else None


def _index_events(index: dict[Lookup, tuple[int, int | None] | None], rows: Iterable[Record]) -> set[Lookup]:
    """Fill requested keys only. Multiple live records with the same key are ambiguous."""
    seen: set[Lookup] = set()
    if index:
        for r in rows:
            d = r["data"]
            locator = event_locator(d)
            if locator is None or d.get("recovered"):
                continue
            stamp = r["timestamp_ns"]
            keys = [(locator, None)]
            if type(stamp) is int:
                keys.append((locator, stamp))
            for key in keys:
                if key in index:
                    index[key] = None if key in seen else (r["id"], stamp)
                    seen.add(key)
    return seen


def _records(text: str, grouped_json: bool) -> Iterator[object]:
    try:
        if grouped_json:
            yield from json.loads(text)
        else:
            for line in text.split("\n"):
                if line.strip():
                    yield json.loads(line)
    except RecursionError as exc:
        raise ValueError("excessive JSON nesting") from exc


@dataclass(frozen=True, slots=True)
class ParsedExport:
    artifacts: list[Artifact]
    skipped: int
    provenance: Record
    skipped_reasons: dict[str, int]


def parse_export(engine: str, raw: bytes, rows: Iterable[Record], source: str,
                 *, allow_empty: bool = False) -> ParsedExport:
    if len(raw) > MAX_BYTES:
        raise ValueError("export exceeds 16 MiB")
    if engine not in PARSER_VERSIONS:
        raise ValueError("unknown detection engine")
    text = raw.decode("utf-8-sig").strip()
    grouped_json = text.startswith("[")
    profile = ("grouped-json" if grouped_json else "legacy-grouped-jsonl") if engine == "zircolite" else (
        "json-array" if grouped_json else "jsonl"
    )
    digest = hashlib.sha256(raw).hexdigest()
    provenance = {"engine": engine, "parser_version": PARSER_VERSIONS[engine], "export_profile": profile,
                  "engine_version": None, "sha256": digest}
    pending: list[tuple[int, int, int | None, Hit, Locator | None, Lookup | None, str]] = []
    index: dict[Lookup, tuple[int, int | None] | None] = {}
    skipped: Counter[str] = Counter()
    for i, row in enumerate(_records(text, grouped_json)):
        if not isinstance(row, dict):
            skipped["not_an_object"] += 1
            continue
        accepted = False
        reason = None
        for j, hit in enumerate(_events(engine, row, grouped_json)):
            if hit is None:
                reason = reason or "unsupported_correlation_shape"
                continue
            if not hit.title:
                reason = reason or "missing_rule_title"
                continue
            if not hit.event and hit.correlation_summary is None:
                reason = reason or "missing_event"
                continue
            accepted = True
            for member, finding in _with_members(hit):
                # Zircolite's supported profile provides EventRecordID, not a local row ID or legacy alias.
                locator = _locator(finding.event) if member is None or "EventRecordID" in finding.event else None
                lookup = _lookup(locator, finding)
                if lookup is not None:
                    index[lookup] = None
                aggregate_time = _str(row.get("timestamp")) if finding.aggregate else ""
                pending.append((i, j, member, finding, locator, lookup, aggregate_time))
                if len(pending) > 50000:
                    raise ValueError("more than 50000 detections in one export")
        if not accepted:
            skipped[reason or "no_supported_detection"] += 1
    if not pending and not allow_empty:
        raise ValueError("no supported detections for the selected engine")
    _index_events(index, rows)
    out = []
    for i, j, member, hit, locator, key, aggregate_time in pending:
        link = index.get(key) if key is not None else None
        severity = {"critical": "high", "crit": "high", "high": "high", "med": "medium",
                    "medium": "medium", "low": "low"}.get(hit.level.casefold(), "info")
        position_key = f"{engine}:{digest}:{i}:{j}"
        data: Record = {**provenance, "title": hit.title, "rule_id": hit.rule, "severity": severity,
                        "level": hit.level, "computer": _str(hit.event.get("Computer")),
                        "source_time": hit.source_time, "locator": locator,
                        "row": i + 1, "match": j + 1, "key": position_key}
        if hit.aggregate:
            data.update(detection_kind="aggregate", aggregate_time=aggregate_time, document_path=hit.document_path)
        if hit.correlation_summary is not None:
            data.update(detection_kind="correlation_summary", correlation_summary=hit.correlation_summary)
        if member is not None:
            data.update(detection_kind="correlation_member", correlation_key=position_key, evidence_index=member,
                        member_source=hit.member_source, key=f"{position_key}:member:{member}")
        if link:
            data["artifact_id"] = link[0]
            try:
                data["group_key"] = f"{UUID(hit.rule)}:{link[0]}"
            except ValueError:
                pass
        out.append(Artifact("detect.external", KIND, source, link[1] if link else None, data))
    return ParsedExport(out, skipped.total(), provenance, dict(skipped))


def parse(engine: str, raw: bytes, rows: Iterable[Record], source: str) -> tuple[list[Artifact], int]:
    """Compatibility entry point for callers that only need findings and the skip count."""
    result = parse_export(engine, raw, rows, source)
    return result.artifacts, result.skipped


def _chainsaw_identity(data: Record, timestamp_ns: object) -> IncrementalKey | None:
    """Only proven rule/event matches can survive a change of export bytes."""
    if data.get("engine") != "chainsaw" or type(timestamp_ns) is not int:
        return None
    target, locator = data.get("artifact_id"), data.get("locator")
    kind = data.get("detection_kind", "individual")
    if (type(target) is not int or target <= 0 or kind not in ("individual", "aggregate")
            or not isinstance(locator, (tuple, list)) or len(locator) != 4):
        return None
    host, channel, event, record = locator
    if not isinstance(host, str) or not host or not isinstance(channel, str) or not channel:
        return None
    if type(event) is not int or type(record) is not int:
        return None
    if _nanoseconds(_str(data.get("source_time"))) != timestamp_ns:
        return None
    try:
        uid = UUID(_str(data.get("rule_id")))
    except ValueError:
        return None
    if not uid.int:
        return None
    return str(uid), target, (host, channel, event, record), timestamp_ns, kind, _str(data.get("level")).casefold()


def new_detections(engine: str, hits: list[Artifact], prior: list[Record]) -> tuple[list[Artifact], int, int]:
    """Filter exact export positions and confirmed overlap with earlier Chainsaw exports."""
    existing = {r["data"].get("key") for r in prior}
    known: set[IncrementalKey] = set()
    if engine == "chainsaw":
        seen: set[tuple[IncrementalKey, str]] = set()
        ambiguous: set[IncrementalKey] = set()
        for row in prior:
            if row["module"] != "detect.external":
                continue
            data = row["data"]
            key = _chainsaw_identity(data, row["timestamp_ns"])
            digest = _str(data.get("sha256"))
            if key is None or not digest:
                continue
            pair = key, digest
            if pair in seen:
                ambiguous.add(key)
            seen.add(pair)
            known.add(key)
        known.difference_update(ambiguous)
    identities = ([_chainsaw_identity(hit.data, hit.timestamp_ns) for hit in hits] if known
                  else [None] * len(hits))
    counts = Counter(k for k in identities if k is not None)
    new = []
    exact = overlap = 0
    for hit, key in zip(hits, identities, strict=True):
        if hit.data["key"] in existing:
            exact += 1
        elif key is not None and key in known and counts[key] == 1:
            overlap += 1
        else:
            new.append(hit)
    return new, exact, overlap


@dataclass(frozen=True, slots=True)
class ImportPlan:
    new: list[Artifact]
    duplicates_exact: int
    duplicates_incremental: int
    shared_rule_event: int


def plan_import(engine: str, hits: list[Artifact], prior: list[Record]) -> ImportPlan:
    """Shared decisions for a read-only preview and the locked write transaction."""
    new, exact, overlap = new_detections(engine, hits, prior)
    groups = {r["data"].get("group_key") for r in prior}
    shared = 0
    for hit in new:
        if group := hit.data.get("group_key"):
            shared += int(group in groups)
            groups.add(group)
    return ImportPlan(new, exact, overlap, shared)


def import_summary(parsed: ParsedExport, plan: ImportPlan, *, stored: int, audit_ok: bool) -> Record:
    summaries = sum(art.data.get("detection_kind") == "correlation_summary" for art in parsed.artifacts)
    linked = sum("artifact_id" in art.data for art in parsed.artifacts)
    return {
        **parsed.provenance, "found": len(parsed.artifacts), "skipped_rows": parsed.skipped,
        "linked": linked, "unlinked": len(parsed.artifacts) - summaries - linked,
        "correlation_summaries": summaries, "shared_rule_event": plan.shared_rule_event,
        "duplicates_exact": plan.duplicates_exact, "duplicates_incremental": plan.duplicates_incremental,
        "stored": stored, "audit_ok": audit_ok,
    }


def _stored_exact_key(data: Record) -> Lookup | None:
    saved = data.get("locator")
    if not isinstance(saved, (list, tuple)) or len(saved) != 4:
        return None
    host, channel, eid, record = saved
    if type(eid) is not int or type(record) is not int:
        return None
    locator = _locator({"Computer": host, "Channel": channel, "EventID": eid, "EventRecordID": record})
    stamp = _nanoseconds(_str(data.get("source_time")))
    return (locator, stamp) if locator is not None and stamp is not None else None


def rematch(detections: Iterable[Record], existing_links: Iterable[Record],
            events: Iterable[Record]) -> tuple[list[Artifact], dict[str, int]]:
    """Link only previously unlinked source hits, without rewriting either input artifact."""
    related = {r["data"].get("detection_artifact_id") for r in existing_links if r["module"] == "detect.external"
               and type(r["data"].get("detection_artifact_id")) is int}
    index: dict[Lookup, tuple[int, int | None] | None] = {}
    pending: list[tuple[Record, Lookup]] = []
    counts = dict(already_linked=0, summaries=0, insufficient_source=0, no_event=0, ambiguous=0, stored=0)
    for row in detections:
        if row["module"] != "detect.external":
            continue
        data = row["data"]
        kind, engine = data.get("detection_kind"), data.get("engine")
        if kind == "correlation_summary":
            counts["summaries"] += 1
        elif "artifact_id" in data or row["id"] in related:
            counts["already_linked"] += 1
        elif (not isinstance(engine, str) or engine not in PARSER_VERSIONS
              or (engine == "zircolite" and kind != "correlation_member" and "parser_version" not in data)
              or (key := _stored_exact_key(data)) is None):
            # Early untyped Zircolite results could be wrappers rather than source events.
            counts["insufficient_source"] += 1
        else:
            index[key] = None
            pending.append((row, key))
    seen = _index_events(index, events)
    links = []
    for row, key in pending:
        link = index[key]
        if link is None:
            counts["ambiguous" if key in seen else "no_event"] += 1
            continue
        data = row["data"]
        links.append(Artifact("detect.external", LINK_KIND, row["source_path"], None, {
            "detection_artifact_id": row["id"], "artifact_id": link[0], "event_timestamp_ns": link[1],
            "basis": "exact_evtx_locator_and_source_time", "locator": key[0], "source_time": data["source_time"],
        }))
    counts["stored"] = len(links)
    return links, counts
