"""Local EVTX rules. Consume the case event stream without opening a host EVTX."""
import hashlib
import json
import re
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from analizator.contracts.types import Artifact
from analizator.detect.chainsaw_rules import compile_filter
from analizator.detect.sigma_match import SEVERITY
from analizator.detect.sigma_rule import Rule, Unsupported, compile_rule
from analizator.detect.sigma_windows import to_fields
from analizator.detect.zircolite_rules import Parser

MODULE = "detect.evtx_rules"
KIND = "evtx_rule_match"
BUILTIN = [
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


@dataclass
class Pack:
    general: list[Entry] = field(default_factory=list)
    indexed: dict[str, list[Entry]] = field(default_factory=dict)
    skipped: dict[str, str] = field(default_factory=dict)
    counts: Counter[str] = field(default_factory=Counter)
    fingerprints: set[str] = field(default_factory=set)

    def add(self, doc: Any, path: str, builtin: bool = False) -> None:
        try:
            if not isinstance(doc, dict) or not (doc.get("title") or doc.get("name")):
                raise Unsupported("expected a named rule")
            if any(k in doc for k in ("correlation", "aggregate")) or doc.get("correlation_plan") or doc.get("fulltext"):
                raise Unsupported("correlation or fulltext rule")
            if doc.get("status") in ("deprecated", "unsupported") or doc.get("enabled") is False:
                raise Unsupported("inactive rule")
            engine = "builtin" if builtin else "hayabusa_sigma"
            data = dict(doc)
            event_id = None
            if "filter" in doc:
                engine = "chainsaw"
                matcher = compile_filter(doc)
                if isinstance(doc["filter"], dict) and "condition" not in doc["filter"]:
                    event_id = doc["filter"].get("Event.System.EventID")
            elif "rule" in doc and "detection" not in doc:
                engine = "zircolite"
                if doc.get("schema_version", 1) not in (1, 2):
                    raise Unsupported("unsupported Zircolite schema")
                queries = doc["rule"]
                if not isinstance(queries, list) or not queries or not all(isinstance(q, str) for q in queries):
                    raise Unsupported("expected rule array")
                tests = [Parser(q).compile() for q in queries]

                def check_queries(event: dict[str, Any]) -> bool:
                    return any(test(event) is True for test in tests)

                matcher = check_queries
            else:
                det = doc.get("detection")
                if not isinstance(det, dict) or "timeframe" in det:
                    raise Unsupported("expected single-event detection")
                sel = det.get(det["condition"]) if isinstance(det.get("condition"), str) else None
                if isinstance(sel, dict):
                    event_id = sel.get("EventID")
                for key, body in det.items():
                    if key == "condition":
                        continue
                    for part in body if isinstance(body, list) else [body]:
                        if isinstance(part, dict) and (not part or any(isinstance(v, dict) or
                                isinstance(v, list) and any(isinstance(x, (list, dict)) for x in v)
                                for v in part.values())):
                            raise Unsupported("nested or empty selection")
                matcher = compile_rule(doc, path).match
            digest = hashlib.sha256(json.dumps(doc, sort_keys=True, default=str).encode()).hexdigest()
            if digest in self.fingerprints:
                raise Unsupported("duplicate rule")
            data.setdefault("title", doc.get("name"))
            data["id"] = str(doc.get("id") or digest)
            data["level"] = str(doc.get("level", "medium")).lower()
            if data["level"] == "info":
                data["level"] = "informational"
            if data["level"] not in SEVERITY:
                raise Unsupported("unknown level")
            ls = data.get("logsource") or {}
            if not isinstance(ls, dict) or str(ls.get("product", "windows")).lower() != "windows":
                raise Unsupported("not a Windows log source")
            rule = Rule(data["id"], str(data["title"])[:300], data["level"], str(doc.get("status", "")),
                        {k: str(v).lower() for k, v in ls.items() if k in ("service", "category")},
                        [tag for tag in doc.get("tags", []) if isinstance(tag, str)], matcher, path)
            entry = Entry(rule, engine, digest)
            self.fingerprints.add(digest)
            self.counts[engine] += 1
            if isinstance(event_id, (int, str)) and str(event_id).isdecimal():
                self.indexed.setdefault(str(event_id), []).append(entry)
            else:
                self.general.append(entry)
        except (ValueError, KeyError, TypeError, RecursionError, re.error, OverflowError) as exc:
            self.skipped[path] = str(exc)[:180]

    def match(self, rows: Iterable[dict[str, Any]]) -> Iterator[Artifact]:
        for row in rows:
            d = row["data"]
            services, categories, fields = to_fields(d)
            fields.update(SecurityUserID=d.get("user_sid"), ExecutionProcessID=d.get("process_id"),
                          ProviderName=d.get("provider"), ComputerName=d.get("computer"),
                          EventRecordID=d.get("record_id"), RecordID=d.get("record_id"), Level=d.get("level"))
            lower = None
            for group in (self.indexed.get(str(d.get("event_id")), []), self.general):
                for entry in group:
                    rule = entry.rule
                    ls = rule.logsource
                    if ("service" in ls and ls["service"] not in services or
                            "category" in ls and ls["category"] not in categories):
                        continue
                    event = fields
                    if entry.engine == "zircolite":
                        if lower is None:
                            lower = {k.lower(): v for k, v in fields.items()}
                        event = lower
                    if not rule.match(event):
                        continue
                    yield Artifact(MODULE, KIND, row["source_path"], row["timestamp_ns"], {
                        "engine": entry.engine, "title": rule.title, "severity": SEVERITY[rule.level],
                        "rule_id": rule.id, "rule_file": rule.path, "rule_sha256": entry.digest,
                        "artifact_id": row["id"], "event_id": d.get("event_id"), "computer": d.get("computer"),
                        "record_id": d.get("record_id"), "recovered": bool(d.get("recovered")),
                        "key": f"{entry.digest}:{row['id']}",
                    }, rule.attack)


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
    for path in sorted(base.rglob("*")) if base.is_dir() else [base]:
        ext = path.suffix.lower()
        if path.is_symlink() or ext not in (".yaml", ".yml", ".json") or not path.is_file():
            continue
        name = str(path.relative_to(base) if base.is_dir() else path.name)
        try:
            if path.stat().st_size > (64 << 20 if ext == ".json" else 1 << 20):
                raise Unsupported("rule file too large")
            text = path.read_text(encoding="utf-8-sig")
            docs = json.loads(text) if ext == ".json" else yaml.safe_load_all(text)
            if isinstance(docs, dict):
                docs = [docs]
            for i, doc in enumerate(docs, 1):
                pack.add(doc, f"{name}#{i}")
        except (ValueError, OSError, TypeError, RecursionError, yaml.YAMLError) as exc:
            pack.skipped[name] = str(exc)[:180]
    return pack
