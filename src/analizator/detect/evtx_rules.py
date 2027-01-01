"""Local EVTX rules. Consume the case event stream without opening a host EVTX."""
import csv
import hashlib
import json
import re
import sqlite3
from collections import Counter
from collections.abc import Iterable, Iterator
from contextlib import ExitStack, closing
from dataclasses import dataclass, field
from enum import StrEnum
from graphlib import CycleError, TopologicalSorter
from pathlib import Path
from typing import Any

import yaml

from analizator.artifacts.evtx_file import OUTSIDE_DECLARED_CHUNKS
from analizator.contracts.types import Artifact
from analizator.detect.chainsaw_rules import (
    Read,
    compile_filter,
    display_values,
    output_columns,
    required_event_ids,
    tau_fields,
)
from analizator.detect.hayabusa_fields import DEFAULTS, native_view, read_aliases, render, view
from analizator.detect.sigma_match import SEVERITY
from analizator.detect.sigma_rule import Event, Matcher, Rule, Unsupported
from analizator.detect.sigma_windows import sigma_source_text, to_fields
from analizator.detect.windows_correlation import (
    Evidence,
    Plan,
    Scan,
    chainsaw,
    correlation,
    legacy,
)
from analizator.detect.windows_sigma import (
    ALIASES,
    MissingExpansion,
    Patterns,
    compile_windows,
    expand,
    read_patterns,
    selection_ids,
)
from analizator.detect.zircolite_plan import (
    CHANNELS,
    Pipeline,
    Projection,
    keyword,
    read_sources,
    timestamp,
)
from analizator.detect.zircolite_rules import ColumnNames, Parser, TimeParts, event_columns
from analizator.native_core import kernel

MODULE = "detect.evtx_rules"
KIND = "evtx_rule_match"
SKIP_SCHEMA_VERSION = 1


class SkipCategory(StrEnum):
    """Stable identifiers. Human-readable diagnostic wording is not part of this schema."""

    INACTIVE_RULE = "inactive_rule"
    DUPLICATE_RULE = "duplicate_rule"
    UNSUPPORTED_SOURCE = "unsupported_source"
    UNSUPPORTED_FEATURE = "unsupported_feature"
    INVALID_RULE = "invalid_rule"
    INVALID_FILE_FORMAT = "invalid_file_format"
    INPUT_UNREADABLE = "input_unreadable"
    RESOURCE_LIMIT = "resource_limit"
    DEPENDENCY_UNAVAILABLE = "dependency_unavailable"
    CORRELATION_DEPENDENCY = "correlation_dependency"


class _Skip(Unsupported):
    def __init__(self, category: SkipCategory, reason: str) -> None:
        super().__init__(reason)
        self.category = category


def _exception_category(exc: BaseException, *, file: bool) -> SkipCategory:
    if isinstance(exc, _Skip):
        return exc.category
    if isinstance(exc, MissingExpansion):
        return SkipCategory.DEPENDENCY_UNAVAILABLE
    if isinstance(exc, Unsupported):
        return SkipCategory.UNSUPPORTED_FEATURE
    if isinstance(exc, OSError):
        return SkipCategory.INPUT_UNREADABLE
    if isinstance(exc, (RecursionError, OverflowError)):
        return SkipCategory.RESOURCE_LIMIT
    return SkipCategory.INVALID_FILE_FORMAT if file else SkipCategory.INVALID_RULE


BUILTIN: list[tuple[str, str, str, str, int, dict[str, object], str]] = [
    ("rdp", "Remote interactive logon", "low", "Security", 4624, {"LogonType": 10}, "t1021.001"),
    ("audit", "Security log cleared", "high", "Security", 1102, {}, "t1070.001"),
    ("task", "Scheduled task created", "medium", "Security", 4698, {}, "t1053.005"),
    ("service", "Service installed from a temporary directory", "high", "System", 7045,
     {"ImagePath|contains": ["\\Temp\\", "\\AppData\\Local\\Temp\\"]}, "t1543.003"),
    ("defender", "Defender detected a threat", "high", "Microsoft-Windows-Windows Defender/Operational",
     1116, {}, ""),
    ("remote_thread", "Sysmon remote thread", "medium", "Microsoft-Windows-Sysmon/Operational",
     8, {}, "t1055"),
]


@dataclass
class Entry:
    rule: Rule
    engine: str
    digest: str
    plan: Plan | None = None
    generate: bool = False
    dependencies: tuple[str, ...] = ()
    depth: int = 0
    lineage: str = ""
    fulltext: bool = False
    native: bool = False
    details: str = ""
    columns: list[tuple[str, Read]] = field(default_factory=list)


_SHAPES = (("fields", dict), ("system_fields", dict), ("user_paths", dict), ("tau_data", dict),
           ("tau_system", dict))


def well_formed(d: Event) -> bool:
    """The worker is untrusted: one record of the wrong shape must not stop the rules for the case."""
    for key, kind in _SHAPES:
        value = d.get(key)
        if value is not None and not isinstance(value, kind):
            return False
    if "empty_system_fields" in d and not isinstance(d["empty_system_fields"], list):
        return False
    paths = d.get("user_paths")
    if paths:
        for values in paths.values():
            if not isinstance(values, list):
                return False
    return True


def _event_fields(d: Event) -> tuple[set[str], set[str], Event]:
    services, categories, fields = to_fields(d)
    fields.update(SecurityUserID=d.get("user_sid"), ExecutionProcessID=d.get("process_id"),
                  ProviderName=d.get("provider"), ComputerName=d.get("computer"),
                  EventRecordID=d.get("record_id"), RecordID=d.get("record_id"), Level=d.get("level_id", d.get("level")),
                  ExecutionThreadID=d.get("thread_id"))
    for alias, original in ALIASES.items():
        if original in fields:
            fields.setdefault(alias, fields[original])
    if d.get("user_data") and "user_paths" not in d:
        for key, value in (d.get("fields") or {}).items():
            fields.setdefault("UserData" + key, value)
            if key in ("Channel", "SubjectUserName"):
                fields["LogFileCleared" + key] = value
            if key == "PossibleCause":
                fields["OperationEssStartedPossibleCause"] = value
    for key, item in (d.get("system_fields") or {}).items():
        fields[key] = item
    return services, categories, fields


_rule_index = kernel("RuleIndex")


@dataclass(slots=True)
class _Routes:
    # One result per index per stream. Only source eligibility is reusable,
    # never the outcome of a rule or the event payload.
    index: Any
    services: frozenset[str] | None = None
    categories: frozenset[str] | None = None
    entries: tuple[Entry, ...] = ()


def _routes(group: list[Entry]) -> _Routes | None:
    if not _rule_index or len(group) < 32:
        return None
    sources = [entry.rule.logsource for entry in group]
    if not any("category" in ls or "service" in ls for ls in sources):
        return None
    if any(type(ls[k]) is not str for ls in sources for k in ("category", "service") if k in ls):
        return None
    try:
        return _Routes(_rule_index([(None, ls.get("category"), ls.get("service")) for ls in sources]))
    except UnicodeError:
        return None


def _eligible(group, routes, services, categories):
    if routes is None:
        return group
    if routes.services == services and routes.categories == categories:
        return routes.entries
    try:
        ids = routes.index.candidates("", tuple(categories), tuple(services))
    except (UnicodeError, TypeError):
        return group
    selected = map(group.__getitem__, ids)
    # Unknown channels come from the input. Avoid retaining oversized names.
    if any(len(name) > 256 for name in services):
        return selected
    routes.entries = tuple(selected)
    routes.services = frozenset(services)
    routes.categories = frozenset(categories)
    return routes.entries


Hits = dict[int, dict[tuple[str, tuple[str, ...]], tuple[Entry, Event, dict[int, Evidence]]]]


@dataclass
class Pack:
    general: list[Entry] = field(default_factory=list)
    indexed: dict[str, list[Entry]] = field(default_factory=dict)
    skipped: dict[str, str] = field(default_factory=dict)
    counts: Counter[str] = field(default_factory=Counter)
    fingerprints: set[str] = field(default_factory=set)

    aliases: dict[str, str] = field(default_factory=lambda: dict(DEFAULTS))
    alias_digest: str = ""
    pattern_root: Path | None = None
    pattern_cache: dict[str, tuple[str, Patterns]] = field(default_factory=dict)
    expansions: dict[str, list[str]] = field(default_factory=dict)
    symbols: dict[str, list[Entry]] = field(default_factory=dict)
    pending: list[Entry] = field(default_factory=list)
    links: dict[str, list[tuple[Entry, int]]] = field(default_factory=dict)
    hidden: set[str] = field(default_factory=set)
    pipelines: list[tuple[Entry, Pipeline]] = field(default_factory=list)
    diagnostics: dict[str, dict[str, int]] = field(default_factory=dict)
    incomplete: Counter[str] = field(default_factory=Counter)
    channels: dict[str, str] = field(default_factory=lambda: dict(CHANNELS))
    clock: TimeParts = field(default_factory=TimeParts)
    query_columns: set[str] = field(default_factory=set)
    malformed: int = 0
    _skip_codes: dict[str, SkipCategory] = field(default_factory=dict)

    def skip(self, path: str, exc: BaseException, *, file: bool = False) -> None:
        self.skipped[path] = str(exc)[:180]
        self._skip_codes[path] = _exception_category(exc, file=file)

    def reason_codes(self) -> dict[str, str]:
        return {name: self._skip_codes.get(name, SkipCategory.UNSUPPORTED_FEATURE).value
                for name in sorted(self.skipped)}

    def skipped_categories(self) -> dict[str, int]:
        counts = Counter(self._skip_codes.get(name, SkipCategory.UNSUPPORTED_FEATURE).value for name in self.skipped)
        return dict(sorted(counts.items()))

    def _bind(self, target: Entry, sources: list[Entry]) -> None:
        plan = target.plan
        assert plan is not None
        if len({s.digest for s in sources}) != len(sources):
            raise _Skip(SkipCategory.CORRELATION_DEPENDENCY, "multiple references to the same rule")
        depth = 1 + max(s.depth for s in sources)
        if depth > 32:
            raise _Skip(SkipCategory.RESOURCE_LIMIT, "correlation chain exceeds 32 levels")
        for index, source in enumerate(sources):
            child = source.plan
            if child is None:
                continue
            if not child.refs or not source.depth:
                raise _Skip(SkipCategory.CORRELATION_DEPENDENCY, "unresolved or non-Sigma aggregate")
            if (not set(plan.group_fields(index)).issubset(child.groups)
                    or (plan.distinct and plan.distinct not in child.groups)):
                raise _Skip(SkipCategory.CORRELATION_DEPENDENCY, "parent field outside child group keys")
            if plan.kind.endswith("_count") and len(sources) != 1:
                raise _Skip(SkipCategory.UNSUPPORTED_FEATURE, "nested count requires a single correlation source")
        target.depth = depth
        target.dependencies = tuple(s.digest for s in sources)
        lineage = target.digest + "".join(s.lineage or s.digest for s in sources)
        target.lineage = hashlib.sha256(lineage.encode()).hexdigest()
        for index, source in enumerate(sources):
            self.links.setdefault(source.digest, []).append((target, index))
            if not target.generate:
                self.hidden.add(source.digest)
        self.counts[target.engine] += 1

    def resolve(self) -> None:
        if not self.pending:
            return
        pending = {entry.digest: entry for entry in self.pending}
        graph: TopologicalSorter[str] = TopologicalSorter()
        inputs: dict[str, list[Entry]] = {}
        for key, entry in pending.items():
            assert entry.plan is not None
            groups = [self.symbols.get(ref, []) for ref in entry.plan.refs]
            inputs[key] = [g[0] for g in groups if len(g) == 1]
            graph.add(key, *(s.digest for s in inputs[key] if s.digest in pending))
        try:
            graph.prepare()
        except CycleError:
            # Still bind independent components. Cycles and their dependents stay pending.
            pass
        while graph.is_active():
            ready = graph.get_ready()
            for key in ready:
                target = pending.pop(key)
                assert target.plan is not None
                try:
                    if len(inputs[key]) != len(target.plan.refs):
                        raise _Skip(SkipCategory.CORRELATION_DEPENDENCY, "unknown or ambiguous correlation reference")
                    self._bind(target, inputs[key])
                except Unsupported as exc:
                    self.skip(target.rule.path, exc)
                    self.fingerprints.discard(key)
            graph.done(*ready)
        for key, target in pending.items():
            self.skip(target.rule.path, _Skip(SkipCategory.CORRELATION_DEPENDENCY, "cyclic correlation dependency"))
            self.fingerprints.discard(key)
        # Rejected entries must not make a later retry ambiguous.
        rejected = {entry.digest for entry in self.pending if not entry.depth}
        if rejected:
            for name, entries in self.symbols.items():
                self.symbols[name] = [e for e in entries if e.digest not in rejected]
        self.pending.clear()

    def add(self, doc: Any, path: str, builtin: bool = False) -> None:
        try:
            if not isinstance(doc, dict) or not (doc.get("title") or doc.get("name")):
                raise _Skip(SkipCategory.INVALID_RULE, "expected a named rule")
            if "aggregate" in doc and "filter" not in doc:
                raise _Skip(SkipCategory.INVALID_RULE, "aggregate requires Chainsaw filter")
            if doc.get("status") in ("deprecated", "unsupported") or doc.get("enabled") is False:
                raise _Skip(SkipCategory.INACTIVE_RULE, "inactive rule")
            engine = "builtin" if builtin else "hayabusa_sigma"
            data = dict(doc)
            native = str(doc.get("ruletype", "")).lower() == "hayabusa"
            dependencies: dict[str, str] = {}
            explicit_channel = False
            event_ids: set[str] = set()
            matcher: Matcher
            plan = None
            pipeline = None
            needs_text = False
            if "correlation_plan" in doc or isinstance(doc.get("correlation"), dict) or doc.get("correlation"):
                if "correlation_plan" in doc:
                    engine = "zircolite"
                    pipeline = Pipeline.parse(doc, self.channels)
                    needs_text = pipeline.fulltext
                else:
                    plan = correlation(doc["correlation"])

                def never(event: dict[str, Any]) -> bool:
                    return False

                matcher = never
            elif "filter" in doc:
                if "aggregate" in doc:
                    plan = chainsaw(doc["aggregate"])
                engine = "chainsaw"
                matcher = compile_filter(doc)
                event_ids = required_event_ids(doc["filter"])
            elif "rule" in doc and "detection" not in doc:
                engine = "zircolite"
                needs_text = keyword(doc)
                queries = doc["rule"]
                if not isinstance(queries, list) or not queries or not all(isinstance(q, str) for q in queries):
                    raise _Skip(SkipCategory.INVALID_RULE, "expected rule array")
                if not needs_text and any("_sigma_fulltext" in q.lower() for q in queries):
                    raise _Skip(SkipCategory.INVALID_RULE, "missing fulltext requirement")
                parsers = [Parser(q, self.clock, strict=doc.get("schema_version") == 5) for q in queries]
                tests = [parser.compile() for parser in parsers]
                if set().union(*(p.functions for p in parsers)) != set(doc.get("required_sql_functions", [])):
                    raise _Skip(SkipCategory.INVALID_RULE, "SQL function declarations do not match predicates")
                for parser in parsers:
                    self.query_columns.update(parser.columns)
                if not needs_text and all(parser.event_ids for parser in parsers):
                    event_ids = {eid for parser in parsers for eid in parser.event_ids}

                def check_queries(event: dict[str, Any]) -> bool:
                    for test in tests:
                        if test(event) is True:
                            return True
                    return False

                matcher = check_queries
            else:
                det = doc.get("detection")
                if not isinstance(det, dict):
                    raise _Skip(SkipCategory.INVALID_RULE, "expected single-event detection")
                if "|expand" in str(det):
                    det = expand(det, self.expansions)
                    doc = dict(doc, detection=det)
                if native and "condition" not in det and len(det) == 1:
                    det = dict(det, condition=next(iter(det)))
                det, plan = legacy(det)
                sel = det.get(det["condition"]) if isinstance(det.get("condition"), str) else None
                explicit_channel = native and isinstance(sel, dict) and isinstance(sel.get("Channel"), str)
                event_ids = selection_ids(det)

                def resolve_list(key: str) -> Patterns:
                    if self.pattern_root is None:
                        raise _Skip(SkipCategory.DEPENDENCY_UNAVAILABLE, "pattern list requires a local rule pack")
                    if key not in self.pattern_cache:
                        if len(self.pattern_cache) >= 128:
                            raise _Skip(SkipCategory.RESOURCE_LIMIT, "too many pattern lists")
                        try:
                            self.pattern_cache[key] = read_patterns(self.pattern_root, key)
                        except OSError as exc:
                            raise _Skip(SkipCategory.DEPENDENCY_UNAVAILABLE, f"cannot read {key}") from exc
                    dependencies[key], patterns = self.pattern_cache[key]
                    return patterns

                matcher = compile_windows(det, resolve_list, native=native)
            digest = hashlib.sha256(json.dumps(doc, sort_keys=True, default=str).encode()).hexdigest()
            if dependencies:
                payload = json.dumps(dependencies, sort_keys=True)
                digest = hashlib.sha256((digest + payload).encode()).hexdigest()
            if engine == "hayabusa_sigma" and self.alias_digest:
                digest = hashlib.sha256((digest + self.alias_digest).encode()).hexdigest()
            if pipeline and pipeline.routes:
                routes = json.dumps(pipeline.routes, sort_keys=True)
                digest = hashlib.sha256((digest + routes).encode()).hexdigest()
            if digest in self.fingerprints:
                raise _Skip(SkipCategory.DUPLICATE_RULE, "duplicate rule")
            data.setdefault("title", doc.get("name"))
            data["id"] = str(doc.get("id") or digest)
            data["level"] = str(doc.get("level", "medium")).lower()
            if data["level"] == "info":
                data["level"] = "informational"
            if data["level"] not in SEVERITY:
                raise _Skip(SkipCategory.INVALID_RULE, "unknown level")
            ls = data.get("logsource") or {}
            if not isinstance(ls, dict) or str(ls.get("product", "windows")).lower() != "windows":
                raise _Skip(SkipCategory.UNSUPPORTED_SOURCE, "not a Windows log source")
            rule = Rule(data["id"], str(data["title"])[:300], data["level"], str(doc.get("status", "")),
                        {k: str(v).lower() for k, v in ls.items() if k in ("service", "category")},
                        [tag for tag in (doc.get("tags") or []) if isinstance(tag, str)], matcher, path)
            if explicit_channel:
                rule.logsource.pop("service", None)
            entry = Entry(rule, engine, digest, plan, fulltext=needs_text, native=native)
            if engine == "hayabusa_sigma" and isinstance(doc.get("details"), str):
                entry.details = doc["details"][:8192]
            if engine == "chainsaw":
                entry.columns = output_columns(doc.get("fields"))
            self.fingerprints.add(digest)
            if pipeline:
                self.pipelines.append((entry, pipeline))
                self.counts[engine] += 1
                return
            for ref in {data["id"], str(doc.get("name") or "")} - {""}:
                self.symbols.setdefault(ref, []).append(entry)
            if plan and plan.refs:
                entry.generate = doc["correlation"].get("generate") is True
                self.pending.append(entry)
                return
            self.counts[engine] += 1
            if event_ids:
                for event_id in sorted(event_ids):
                    self.indexed.setdefault(event_id, []).append(entry)
            else:
                self.general.append(entry)
        except (ValueError, KeyError, TypeError, RecursionError, re.error, OverflowError) as exc:
            self.skip(path, exc)

    def match(self, rows: Iterable[dict[str, Any]]) -> Iterator[Artifact]:
        self.resolve()
        self.incomplete.clear()
        self.diagnostics.clear()
        self.malformed = 0
        with ExitStack() as stack:
            db = None
            if self.clock.required:
                self.clock.db = sqlite3.connect(":memory:")
                stack.callback(self.clock.close)
            if self.pipelines:
                db = stack.enter_context(closing(Projection([p for _, p in self.pipelines])))
            yield from self._stream(rows, db)
            if db is not None:
                for entry, pipeline in self.pipelines:
                    if pipeline.fulltext and self.incomplete[entry.rule.path]:
                        continue
                    try:
                        totals: dict[str, int] = {}
                        for row, info in db.run(pipeline, totals):
                            yield _artifact(entry, row, info)
                        if totals:
                            self.diagnostics[entry.rule.path] = totals
                    except (sqlite3.Error, ValueError, TypeError, OverflowError) as exc:
                        raise ValueError(f"{entry.rule.path}: correlation failed: {exc}") from exc

    def _stream(self, rows: Iterable[dict[str, Any]], db: Projection | None) -> Iterator[Artifact]:
        scans: dict[str, tuple[Entry, Scan]] = {}
        # Compute requirements once per stream, including plans without scalar filters.
        z_all = db is not None or any(e.engine == "zircolite" for e in self.general)
        z_ids = {key for key, group in self.indexed.items() if any(e.engine == "zircolite" for e in group)}
        column_names = ColumnNames()
        need_clock = "systemtime" in self.query_columns
        need_ecs = any(k.startswith("process.") for k in self.query_columns)
        if db is not None:
            need_ecs |= any(k.startswith("process.") for k in db.cols)
        ordinary = {k: v for k, v in self.aliases.items() if not v.startswith("Event.UserData.")}
        system_aliases = {k: v for k, v in ordinary.items() if v.startswith("Event.System.")}
        general = _routes(self.general)
        routes = {key: _routes(group) for key, group in self.indexed.items()}
        for row in rows:
            d = row["data"]
            if not well_formed(d):
                self.malformed += 1
                continue
            # Keep single-record detections available, but not aggregate inputs
            # from chunks outside the file header's declared range.
            aggregate = d.get("recovery_basis") != OUTSIDE_DECLARED_CHUNKS
            eid = str(d.get("event_id"))
            candidates = self.indexed.get(eid)
            if not (candidates or self.general or db is not None):
                continue
            hits: Hits = {}
            services, categories, fields = _event_fields(d)
            tau = sigma = native_fields = lower = None
            if z_all or eid in z_ids:
                lower = event_columns(fields, names=column_names, ecs=need_ecs)
                lower.pop("_sigma_fulltext", None)
                if need_clock:
                    lower["systemtime"] = timestamp(row["timestamp_ns"])
                if isinstance(d.get("source_values_v1"), str):
                    lower["_sigma_fulltext"] = d["source_values_v1"]
                if db is not None and aggregate:
                    if "_sigma_fulltext" not in lower:
                        for owner, pipeline in self.pipelines:
                            if pipeline.fulltext and any(
                                    t == "logs" or pipeline.routes[t] == str(d.get("channel") or "").casefold()
                                    for t in pipeline.text_tables):
                                self.incomplete[owner.rule.path] += 1
                    try:
                        db.add(row, lower)
                    except sqlite3.Error as exc:
                        raise ValueError(f"Zircolite projection failed: {exc}") from exc
            for group, index in ((candidates or (), routes.get(eid)), (self.general, general)):
                for entry in _eligible(group, index, services, categories):
                    rule = entry.rule
                    ls = rule.logsource
                    if ("service" in ls and ls["service"] not in services or
                            "category" in ls and ls["category"] not in categories):
                        continue
                    event = fields
                    if entry.engine == "chainsaw":
                        if tau is None:
                            tau = tau_fields(d, fields)
                        event = tau
                    elif entry.engine == "hayabusa_sigma":
                        aliases = self.aliases if d.get("user_data") else ordinary
                        if entry.native:
                            if native_fields is None:
                                hay = view(d, fields, aliases) if aliases else fields
                                native_fields = native_view(d, hay, system_aliases)
                            event = native_fields
                        else:
                            if sigma is None:
                                exact = sigma_source_text(d)
                                exact_fields = fields if exact is d else _event_fields(exact)[2]
                                sigma = view(exact, exact_fields, aliases) if aliases else exact_fields
                            event = sigma
                    elif entry.engine == "zircolite":
                        assert lower is not None
                        if entry.fulltext and "_sigma_fulltext" not in lower:
                            self.incomplete[rule.path] += 1
                            continue
                        event = lower
                    if not rule.match(event):
                        continue
                    if aggregate and entry.digest in self.links:
                        _forward(self.links[entry.digest], hits, Evidence((row["id"],)), event)
                    if entry.plan:
                        if aggregate:
                            hits.setdefault(0, {})[entry.digest, ()] = (entry, event, {0: Evidence((row["id"],))})
                    elif entry.digest not in self.hidden:
                        hit = _artifact(entry, row, {})
                        if entry.details:
                            hit.data["details"] = render(entry.details, event)
                        if entry.columns:
                            hit.data["display_fields"] = display_values(entry.columns, event)
                        yield hit
            # A parent can receive direct and derived matches for the same record.
            # Wait for all lower levels before advancing each projected group.
            while hits:
                for (digest, _), (target, source, matched) in hits.pop(min(hits)).items():
                    if digest not in scans:
                        assert target.plan is not None
                        scans[digest] = target, Scan(target.plan, nested=target.depth > 1)
                    info = scans[digest][1].add(row, source, matched)
                    if info:
                        if digest in self.links:
                            evidence = Evidence(tuple(info["artifact_ids"]), bool(
                                info.get("omitted_artifact_ids") or info.get("evidence_truncated")))
                            assert target.plan is not None
                            keys: Event = dict(zip(target.plan.groups, info["group"], strict=True))
                            _forward(self.links[digest], hits, evidence, keys, info["group"])
                        if digest not in self.hidden:
                            yield _artifact(target, row, info)
        for target, scan in scans.values():
            for last, info in scan.finish():
                yield _artifact(target, last, info)


def _forward(links: list[tuple[Entry, int]], hits: Hits,
             evidence: Evidence, event: Event, child_group: tuple[str, ...] | None = None) -> None:
    for target, index in links:
        plan = target.plan
        assert plan is not None
        values = tuple(event.get(k) for k in plan.group_fields(index))
        if not all(isinstance(v, (str, int)) for v in values):
            continue
        # A single record can match selectors with different endpoint roles.
        group = tuple(map(str, values))
        source = event
        if plan.projections:
            source = dict(zip(plan.groups, group, strict=True))
            if plan.distinct:
                source[plan.distinct] = event.get(plan.distinct)
        level = hits.setdefault(target.depth, {})
        # A nested count has a single source. Keep separate child occurrences
        # even when the parent drops one or more grouping fields.
        slot = child_group if child_group is not None and plan.kind.endswith("_count") else group
        _, _, matched = level.setdefault((target.digest, slot), (target, source, {}))
        matched[index] = Evidence.merge((matched[index], evidence)) if index in matched else evidence


def _artifact(entry: Entry, row: dict[str, Any], extra: dict[str, Any]) -> Artifact:
    rule, d = entry.rule, row["data"]
    key = f"{entry.digest}:{row['id']}"
    if extra:
        if entry.dependencies:
            extra["source_rule_sha256"] = entry.dependencies
            if entry.depth > 1:
                extra["correlation_chain_sha256"] = entry.lineage
        identity = extra
        if "first_artifact_id" in extra:
            # Adding navigation metadata must not duplicate alerts from an earlier scan.
            identity = {k: v for k, v in extra.items() if k not in ("artifact_ids", "omitted_artifact_ids")}
        key += ":" + hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
    return Artifact(MODULE, KIND, row["source_path"], row["timestamp_ns"], {
        "engine": entry.engine, "title": rule.title, "severity": SEVERITY[rule.level],
        "rule_id": rule.id, "rule_file": rule.path, "rule_sha256": entry.digest,
        "artifact_id": row["id"], "event_id": d.get("event_id"), "computer": d.get("computer"),
        "record_id": d.get("record_id"), "recovered": bool(d.get("recovered")),
        "key": key,
        **({"recovery_basis": OUTSIDE_DECLARED_CHUNKS}
           if d.get("recovery_basis") == OUTSIDE_DECLARED_CHUNKS else {}),
        **extra}, rule.attack)



def load(root: str) -> Pack:
    pack = Pack()
    if root == "builtin":
        for ident, title, level, channel, eid, extra, tag in BUILTIN:
            pack.add({"title": title, "id": "analizator-" + ident, "level": level,
                      "tags": ["attack." + tag] if tag else [],
                      "detection": {"s": {"Channel": channel, "EventID": eid, **extra}, "condition": "s"}},
                     "builtin/" + ident, True)
        return pack
    base = Path(root)
    if not base.exists():
        raise ValueError(f"rules not found: {root}")
    folder = (base if base.is_dir() else base.parent) / "config" / "expand"
    pack.pattern_root = folder.parent.parent
    pack.channels = read_sources(folder.parent / "zircolite_sources.json")
    alias_file = folder.parent / "eventkey_alias.txt"
    try:
        configured = read_aliases(alias_file)
    except (OSError, ValueError, csv.Error) as exc:
        raise ValueError(f"{alias_file}: {exc}") from exc
    if configured:
        pack.aliases.update(configured)
        pack.alias_digest = hashlib.sha256(json.dumps(configured, sort_keys=True).encode()).hexdigest()
    if not folder.is_symlink() and not folder.parent.is_symlink():
        for item in sorted(folder.glob("*.txt")):
            try:
                if item.is_file() and not item.is_symlink() and item.stat().st_size <= 1 << 20:
                    pack.expansions[item.stem] = [v.strip() for v in item.read_text(encoding="utf-8-sig").splitlines()
                                                  if v.strip() and not v.lstrip().startswith("#")]
            except (OSError, UnicodeError) as exc:
                pack.skip(str(item), exc, file=True)
    for path in sorted(base.rglob("*")) if base.is_dir() else [base]:
        if path == folder.parent / "zircolite_sources.json":
            continue
        ext = path.suffix.lower()
        if path.is_symlink() or ext not in (".yaml", ".yml", ".json") or not path.is_file():
            continue
        name = str(path.relative_to(base) if base.is_dir() else path.name)
        try:
            if path.stat().st_size > (64 << 20 if ext == ".json" else 1 << 20):
                raise _Skip(SkipCategory.RESOURCE_LIMIT, "rule file too large")
            text = path.read_text(encoding="utf-8-sig")
            docs = json.loads(text) if ext == ".json" else yaml.safe_load_all(text)
            if isinstance(docs, dict):
                docs = [docs]
            for i, doc in enumerate(docs, 1):
                pack.add(doc, f"{name}#{i}")
        except (ValueError, OSError, TypeError, RecursionError, yaml.YAMLError) as exc:
            pack.skip(name, exc, file=True)
    pack.resolve()
    return pack
