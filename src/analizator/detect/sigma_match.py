# FILE: src/analizator/detect/sigma_match.py
"""Sigma rules applied to case artifacts (T-042e2): shell history, cron, auth logs, systemd journal.

Artifacts become Sigma events with a log source (product linux/macos, category, services):
- unix.shell shell_command, unix.cron cron_job -> category process_creation: CommandLine, User and
  Image guessed from the first word (`image_guessed`: no ParentImage, no real exec record);
- auth_event (auth.log/secure, macOS system.log, journal) -> services auth, syslog and the program;
- journal_entry -> services syslog, journald and the identifier; syslog_entry -> syslog and the program;
- windows.evtx evtx_event -> product windows, service by channel, categories (detect/sigma_windows.py).
A rule applies when every key of its logsource fits the event. Matches are new artifacts
`detect.sigma/sigma_match` pointing at the artifact id; the case database is only appended to.
"""
import os
import shlex
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from analizator.contracts.types import Artifact
from analizator.detect.sigma_rule import Rule, Unsupported, compile_rule
from analizator.native_core import kernel

MODULE = "detect.sigma"
KIND = "sigma_match"
MAX_RULE_FILE = 1 << 20
LEVELS = ("informational", "low", "medium", "high", "critical")
SEVERITY = {"informational": "info", "low": "low", "medium": "medium", "high": "high", "critical": "high"}
_rule_index = kernel("RuleIndex")
_MAC_PATHS = ("/Users/", "/private/", "/var/root/", "/Library/", "/System/")


@dataclass(slots=True)
class Event:
    artifact_id: int
    product: str
    categories: set[str]
    services: set[str]
    fields: dict[str, Any]
    path: str
    ts: int | None
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class RuleSet:
    rules: list[Rule]
    skipped: dict[str, str]  # file -> reason


def load_rules(root: str, min_level: str = "informational") -> RuleSet:
    import yaml

    floor = LEVELS.index(min_level)
    rules, skipped = [], {}
    for p in sorted(Path(root).rglob("*.y*ml")):
        rel = str(p.relative_to(root))
        if "deprecated" in p.parts or p.stat().st_size > MAX_RULE_FILE:
            continue
        try:
            for doc in yaml.safe_load_all(p.read_text(encoding="utf-8")):
                if not isinstance(doc, dict) or "detection" not in doc:
                    continue
                r = compile_rule(doc, rel)
                if r.level in LEVELS and LEVELS.index(r.level) >= floor:
                    rules.append(r)
        except (Unsupported, yaml.YAMLError, ValueError, OSError, RecursionError) as exc:
            skipped[rel] = f"{type(exc).__name__}: {exc}"[:200]
    return RuleSet(rules, skipped)


def _product(a: dict[str, Any]) -> str:
    if str(a["module"]).startswith("macos.") or a["source_path"].startswith(_MAC_PATHS):
        return "macos"
    return "linux"


def guess_image(cmd: str) -> str | None:
    try:
        words = shlex.split(cmd, posix=True)
    except ValueError:
        words = cmd.split()
    words = [w for w in words if not ("=" in w and not w.startswith(("/", "-")) and w.split("=", 1)[0].isidentifier())]
    if not words:
        return None
    w = words[0]
    return w if w.startswith("/") else ("/usr/bin/" + os.path.basename(w) if "/" not in w else w)


def to_event(a: dict[str, Any]) -> Event | None:
    d, kind, mod = a["data"], a["kind"], str(a["module"])
    prod = _product(a)
    if kind in ("shell_command", "cron_job") and isinstance(d.get("command"), str):
        cmd = d["command"]
        f = {"CommandLine": cmd, "Image": guess_image(cmd), "User": d.get("user")}
        return Event(a["id"], prod, {"process_creation"}, set(), f, a["source_path"], a["timestamp_ns"],
                     {"image_guessed": True, "excerpt": cmd[:500]})
    if kind == "auth_event":
        prog = str(d.get("program") or "")
        line = str(d.get("line") or d.get("message") or "")
        f = {k: v for k, v in d.items() if isinstance(v, (str, int)) and k not in ("severity",)}
        f["message"] = line
        return Event(a["id"], prod, set(), {"auth", "syslog", prog.lower()}, f, a["source_path"], a["timestamp_ns"],
                     {"excerpt": line[:500]})
    if kind == "journal_entry" and mod.startswith("linux."):
        ident = str(d.get("identifier") or d.get("comm") or "")
        f = {k: v for k, v in d.items() if isinstance(v, (str, int)) and k != "severity"}
        return Event(a["id"], "linux", set(), {"syslog", "journald", ident.lower()}, f, a["source_path"],
                     a["timestamp_ns"], {"excerpt": str(d.get("message", ""))[:500]})
    if kind == "syslog_entry":  # T-057a: plain syslog files
        prog = str(d.get("program") or "")
        f = {k: v for k, v in d.items() if isinstance(v, (str, int)) and k != "severity"}
        return Event(a["id"], prod, set(), {"syslog", prog.lower()}, f, a["source_path"], a["timestamp_ns"],
                     {"excerpt": str(d.get("message", ""))[:500]})
    if kind == "evtx_event" and mod == "windows.evtx":
        from analizator.detect.sigma_windows import to_fields

        services, cats, f = to_fields(d)
        return Event(a["id"], "windows", cats, services, f, a["source_path"], a["timestamp_ns"],
                     {"excerpt": f"EventID {d.get('event_id')} {d.get('channel')} record {d.get('record_id')}"})
    return None


def applies(rule: Rule, ev: Event) -> bool:
    ls = rule.logsource
    if "product" in ls and ls["product"] != ev.product:
        return False
    if "category" in ls and ls["category"] not in ev.categories:
        return False
    return "service" not in ls or ls["service"] in ev.services


def match(rules: Iterable[Rule], artifacts: Iterable[dict[str, Any]],
          seen: set[tuple[str, int]] | None = None) -> Iterator[Artifact]:
    rules = list(rules)
    index = None
    if _rule_index:
        index = _rule_index([(r.logsource.get("product"), r.logsource.get("category"),
                              r.logsource.get("service")) for r in rules])
    seen = seen if seen is not None else set()
    for a in artifacts:
        ev = to_event(a)
        if ev is None:
            continue
        candidates = index.candidates(ev.product, tuple(ev.categories), tuple(ev.services)) if index else range(len(rules))
        for candidate in candidates:
            r = rules[candidate]
            if (r.id, ev.artifact_id) in seen or not applies(r, ev):
                continue
            try:
                hit = r.match(ev.fields)
            except (ValueError, TypeError):
                continue
            if hit:
                seen.add((r.id, ev.artifact_id))
                yield Artifact(MODULE, KIND, ev.path, ev.ts, {
                    "severity": SEVERITY.get(r.level, "medium"), "rule_id": r.id, "title": r.title,
                    "level": r.level, "status": r.status, "rule_file": r.path, "logsource": r.logsource,
                    "artifact_id": ev.artifact_id, "artifact_kind": a["kind"], **ev.extra}, r.attack)


def previous(artifacts: Iterable[dict[str, Any]]) -> set[tuple[str, int]]:
    """(rule id, artifact id) pairs already recorded, so a re-run adds only new matches."""
    return {(str(a["data"].get("rule_id")), int(a["data"].get("artifact_id", -1)))
            for a in artifacts if a["kind"] == KIND}
