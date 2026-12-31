"""Chronological EVTX correlations. Keep scan state separate from rule definitions."""
import operator
import re
from collections import Counter, OrderedDict, deque
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from itertools import islice
from typing import Any

from analizator.detect.chainsaw_rules import field_name
from analizator.detect.sigma_rule import Event, Unsupported
from analizator.native_core import kernel

_native = kernel("Correlation")

OPS = {"eq": operator.eq, "gt": operator.gt, "gte": operator.ge, "lt": operator.lt,
       "lte": operator.le, "neq": operator.ne}
SYMBOLS = {"==": "eq", "=": "eq", ">": "gt", ">=": "gte", "<": "lt", "<=": "lte", "!=": "neq"}
UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
LEGACY = re.compile(r"(.+?)\s*\|\s*count\(\s*([\w.-]*)\s*\)\s*(?:by\s+([\w., -]+?))?\s*"
                    r"(>=|<=|==|!=|=|<|>)\s*([0-9]+)\s*", re.S)
# The 0.12.0 kernel evicts the oldest ID instead of the last one.
_merge_evidence = kernel("merge_evidence_v2")


def duration(text: Any) -> int:
    m = re.fullmatch(r"([1-9][0-9]{0,8})([smhdw])", str(text))
    if not m:
        raise Unsupported("invalid timespan")
    return int(m[1]) * UNITS[m[2]] * 1_000_000_000


def names(items: Any) -> tuple[str, ...]:
    if not isinstance(items, list) or not all(isinstance(v, str) and v for v in items):
        raise Unsupported("expected list of field or rule names")
    return tuple(items)


@dataclass(frozen=True)
class Plan:
    kind: str
    groups: tuple[str, ...]
    span: int | None
    op: str = "gte"
    threshold: int = 1
    distinct: str = ""
    refs: tuple[str, ...] = ()
    projections: tuple[tuple[str, ...], ...] = ()

    def group_fields(self, index: int) -> tuple[str, ...]:
        return self.projections[index] if self.projections else self.groups


def chainsaw(body: Any) -> Plan:
    if not isinstance(body, dict) or set(body) != {"fields", "count"}:
        raise Unsupported("expected aggregate fields and count")
    m = re.fullmatch(r"(>=|<=|==|=|>|<)?\s*([0-9]+)", str(body["count"]))
    if not m:
        raise Unsupported("invalid Chainsaw count")
    return Plan("event_count", tuple(field_name(v) for v in names(body["fields"])), None,
                SYMBOLS[m[1] or "="], int(m[2]))


def legacy(det: Event) -> tuple[Event, Plan | None]:
    m = LEGACY.fullmatch(str(det.get("condition")))
    if not m:
        if "timeframe" in det:
            raise Unsupported("timeframe requires count")
        return det, None
    normal = dict(det, condition=m[1])
    span = duration(normal.pop("timeframe")) if "timeframe" in normal else None
    groups = tuple(v.strip() for v in m[3].split(",")) if m[3] else ()
    return normal, Plan("value_count" if m[2] else "event_count", groups, span, SYMBOLS[m[4]], int(m[5]), m[2])


def correlation(body: Any) -> Plan:
    options = {"type", "rules", "timespan", "group-by", "condition", "generate", "aliases"}
    if not isinstance(body, dict) or set(body) - options:
        raise Unsupported("unsupported correlation options")
    kind = body["type"]
    refs = names(body["rules"])
    if not refs or len(set(refs)) != len(refs):
        raise Unsupported("missing or duplicate references")
    groups = names(body.get("group-by", []))
    aliases = body.get("aliases", {})
    if not isinstance(aliases, dict) or set(aliases) - set(groups):
        raise Unsupported("expected aliases for group-by fields")
    projections: tuple[tuple[str, ...], ...] = ()
    if aliases:
        if len(groups) * len(refs) > 4096:
            raise Unsupported("correlation alias projection limit")
        for mapping in aliases.values():
            if (not isinstance(mapping, dict) or set(mapping) != set(refs)
                    or not all(isinstance(v, str) and v for v in mapping.values())):
                raise Unsupported("expected one field per referenced rule in alias")
        projections = tuple(tuple(aliases[g][ref] if g in aliases else g for g in groups) for ref in refs)
    span = duration(body["timespan"])
    if kind in ("temporal", "temporal_ordered") and "condition" not in body:
        return Plan(kind, groups, span, refs=refs, projections=projections)
    if kind not in ("event_count", "value_count") or not isinstance(body.get("condition"), dict):
        raise Unsupported("unsupported correlation type or condition")
    cond = dict(body["condition"])
    distinct = cond.pop("field", None) if kind == "value_count" else ""
    if isinstance(distinct, str) and distinct in aliases:
        raise Unsupported("aliases apply only to group-by")
    if not isinstance(distinct, str) or (kind == "value_count" and not distinct) or len(cond) != 1:
        raise Unsupported("invalid count condition")
    op, n = next(iter(cond.items()))
    if op not in OPS or type(n) is not int or n < 0:
        raise Unsupported("invalid count comparison")
    return Plan(kind, groups, span, op, n, distinct, refs, projections)


@dataclass(frozen=True, slots=True)
class Evidence:
    ids: tuple[int, ...]
    truncated: bool = False

    @classmethod
    def merge(cls, parts: Iterable[Evidence]) -> Evidence:
        if _merge_evidence:
            parts = tuple(parts)
            try:
                ids, truncated = _merge_evidence(tuple(part.ids for part in parts))
                return cls(tuple(ids), truncated or any(part.truncated for part in parts))
            except (OverflowError, TypeError):
                pass
        seen: dict[int, None] = {}
        truncated = False
        for part in parts:
            truncated |= part.truncated
            if not seen and len(part.ids) <= 128:
                seen = dict.fromkeys(part.ids)
                continue
            for rid in part.ids:
                if len(seen) < 128:
                    seen[rid] = None
                elif rid not in seen:
                    truncated = True
                    seen.popitem()
                    seen[rid] = None
        return cls(tuple(seen), truncated)

    def attach(self, info: Event) -> Event:
        info["artifact_ids"] = list(self.ids)
        if self.truncated:
            info["evidence_truncated"] = True
        return info


@dataclass
class Bucket:
    native: Any = field(default=None, repr=False, compare=False)
    updated: int = 0
    count: int = 0
    values: Counter[str] = field(default_factory=Counter)
    recent: deque[tuple[int, Evidence, str]] = field(default_factory=deque)
    sequence: dict[int, tuple[int, int, Evidence]] = field(default_factory=dict)
    previous: dict[int, tuple[int, int, Evidence]] = field(default_factory=dict)
    last: Event = field(default_factory=dict)


class Scan:
    def __init__(self, plan: Plan, *, nested: bool = False):
        self.nested = nested
        self.plan = plan
        self.compact = (not nested and plan.kind in ("event_count", "value_count")
                        and plan.span is not None and hasattr(_native, "count_id"))
        self.buckets: OrderedDict[tuple[str, ...], Bucket] = OrderedDict()

    def add(self, row: Event, event: Event, matched: dict[int, Evidence]) -> Event | None:
        p = self.plan
        ts = row["timestamp_ns"]
        if p.span is not None and not isinstance(ts, int):
            return None
        if any(not isinstance(event.get(k), (str, int)) for k in p.groups):
            return None
        group = tuple(str(event[k]) for k in p.groups)
        if p.distinct and not isinstance(event.get(p.distinct), (str, int)):
            return None
        if p.span is not None:
            while self.buckets and next(iter(self.buckets.values())).updated < ts - p.span:
                self.buckets.popitem(last=False)
        if group not in self.buckets:
            self.buckets[group] = Bucket(native=_native() if _native and p.span is not None else None)
        b = self.buckets[group]
        if p.span is not None:
            b.updated = ts
            self.buckets.move_to_end(group)
        if b.native is not None:
            try:
                return self._advance(group, b, ts, matched, event)
            except (OverflowError, UnicodeEncodeError):
                # Argument conversion failed before insertion. Recover the previous
                # window in order, then process the current row exactly once below.
                if self.compact:
                    while (item := b.native.pop_count()) is not None:
                        stamp, rid, value = item
                        b.recent.append((stamp, Evidence((rid,)), value))
                b.native = None
                if p.distinct:
                    b.values = Counter(item[2] for item in b.recent)
        if p.kind.startswith("temporal"):
            assert p.span is not None
            if p.kind == "temporal_ordered":
                complete = None
                for i in sorted(matched, reverse=True):
                    start, combined = ts, matched[i]
                    if i:
                        prev = b.sequence.get(i - 1)
                        if prev and prev[1] == ts:
                            prev = b.previous.get(i - 1)
                        if not prev or ts - prev[0] > p.span:
                            continue
                        start = prev[0]
                        combined = Evidence.merge((prev[2], combined))
                    old = b.sequence.get(i)
                    if old and old[1] < ts:
                        b.previous[i] = old
                    b.sequence[i] = start, ts, combined
                    if i == len(p.refs) - 1:
                        complete = b.sequence[i]
                if not complete:
                    return None
                evidence = complete[2]
            else:
                for i, part in matched.items():
                    b.sequence[i] = ts, ts, part
                if len(b.sequence) < len(p.refs) or any(ts - v[0] > p.span for v in b.sequence.values()):
                    return None
                evidence = Evidence.merge(b.sequence[i][2] for i in range(len(p.refs)))
            return evidence.attach({"correlation": p.kind, "group": group, "span_ns": p.span})
        value = str(event[p.distinct]) if p.distinct else ""
        b.count += 1
        if p.distinct:
            b.values[value] += 1
        if p.span is None:
            b.last = {**row, "data": {k: row["data"].get(k) for k in ("event_id", "computer", "record_id", "recovered")}}
            return None
        # Multiple base selectors matching one row count as one occurrence.
        b.recent.append((ts, next(iter(matched.values())), value))
        while b.recent[0][0] < ts - p.span:
            _, _, expired_value = b.recent.popleft()
            b.count -= 1
            if p.distinct:
                b.values[expired_value] -= 1
                if not b.values[expired_value]:
                    del b.values[expired_value]
        return self.result(group, b)

    def _advance(self, group: tuple[str, ...], b: Bucket, ts: int,
                 matched: dict[int, Evidence], event: Event) -> Event | None:
        p = self.plan
        assert p.span is not None
        if p.kind == "temporal_ordered":
            complete = None
            for i, older, save in b.native.ordered(ts, p.span, list(matched)):
                start, combined = ts, matched[i]
                if i:
                    prev = (b.previous if older else b.sequence)[i - 1]
                    start = prev[0]
                    combined = Evidence.merge((prev[2], combined))
                if save:
                    b.previous[i] = b.sequence[i]
                b.sequence[i] = start, ts, combined
                if i == len(p.refs) - 1:
                    complete = combined
            if complete is None:
                return None
            evidence = complete
        elif p.kind == "temporal":
            ready = b.native.temporal(ts, p.span, list(matched), len(p.refs))
            for i, part in matched.items():
                b.sequence[i] = ts, ts, part
            if not ready:
                return None
            evidence = Evidence.merge(b.sequence[i][2] for i in range(len(p.refs)))
        else:
            value = str(event[p.distinct]) if p.distinct else ""
            if self.compact:
                ids = next(iter(matched.values())).ids
                if not ids or type(ids[0]) is not int:
                    raise OverflowError("non-native artifact ID")
                b.count, count = b.native.count_id(ts, p.span, ids[0], value if p.distinct else None)
                return self.result(group, b, count)
            expired, count = b.native.count(ts, p.span, value if p.distinct else None)
            b.recent.append((ts, next(iter(matched.values())), value))
            for _ in range(expired):
                b.recent.popleft()
            b.count = len(b.recent)
            return self.result(group, b, count)
        return evidence.attach({"correlation": p.kind, "group": group, "span_ns": p.span})

    def result(self, group: tuple[str, ...], b: Bucket, n: int | None = None) -> Event | None:
        p = self.plan
        if n is None:
            n = len(b.values) if p.distinct else b.count
        if not OPS[p.op](n, p.threshold):
            return None
        info: Event = {"correlation": p.kind, "group": group, "count": n, "span_ns": p.span}
        if self.compact and b.native is not None and b.count:
            ids = b.native.sample_ids()
            info["first_artifact_id"] = ids[0]
            if b.count > len(ids):
                info["omitted_artifact_ids"] = b.count - len(ids)
            info["artifact_ids"] = ids
        elif b.recent:
            info["first_artifact_id"] = b.recent[0][1].ids[0]
            parts = [entry[1] for entry in islice(b.recent, 128)]
            if len(b.recent) > len(parts):
                parts[-1] = b.recent[-1][1]
                if self.nested:
                    info["evidence_truncated"] = True
                else:
                    info["omitted_artifact_ids"] = len(b.recent) - len(parts)
            if self.nested:
                Evidence.merge(parts).attach(info)
            else:
                info["artifact_ids"] = [part.ids[0] for part in parts]
        return info

    def finish(self) -> Iterator[tuple[Event, Event]]:
        if self.plan.span is None:
            for group, bucket in self.buckets.items():
                info = self.result(group, bucket)
                if info:
                    yield bucket.last, info
