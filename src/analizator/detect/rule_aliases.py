"""Explicit, case-local comparison of imported rule IDs. JSON is data, never a rule program."""
import json
import re
from pathlib import Path
from uuid import UUID

ENGINES = frozenset({"hayabusa", "chainsaw", "zircolite"})
MAX_BYTES = 256 << 10
MAX_GROUPS = 1_000
MAX_RULES = 32
_GROUP = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}")
type RuleKey = tuple[str, str]
type RuleAliases = dict[RuleKey, str]


def rule_id(value: object) -> str:
    """Canonicalize UUIDs only. Other identifiers are opaque and case-sensitive."""
    if not isinstance(value, str) or not 0 < len(value) <= 512 or not value.isprintable():
        return ""
    if value.strip() != value:
        return ""
    try:
        uid = UUID(value)
    except ValueError:
        return value
    return str(uid) if uid.int else ""


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def parse_aliases(raw: bytes) -> RuleAliases:
    if len(raw) > MAX_BYTES:
        raise ValueError("rule map exceeds 256 KiB")
    try:
        doc = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique_pairs)
    except RecursionError as exc:
        raise ValueError("rule map is nested too deeply") from exc
    if (not isinstance(doc, dict) or set(doc) != {"version", "groups"}
            or type(doc["version"]) is not int or doc["version"] != 1):
        raise ValueError("expected rule map version 1 with groups")
    groups = doc["groups"]
    if not isinstance(groups, list) or not 1 <= len(groups) <= MAX_GROUPS:
        raise ValueError("expected 1 to 1000 rule groups")
    names: set[str] = set()
    result: RuleAliases = {}
    for group in groups:
        if not isinstance(group, dict) or set(group) != {"id", "rules"}:
            raise ValueError("each rule group needs id and rules")
        name, rules = group["id"], group["rules"]
        if not isinstance(name, str) or not _GROUP.fullmatch(name) or name in names:
            raise ValueError("rule group IDs must be unique simple names")
        names.add(name)
        if not isinstance(rules, list) or not 2 <= len(rules) <= MAX_RULES:
            raise ValueError(f"{name}: expected 2 to {MAX_RULES} rules")
        engines: set[str] = set()
        ids: set[str] = set()
        for row in rules:
            if not isinstance(row, dict) or set(row) != {"engine", "rule_id"}:
                raise ValueError(f"{name}: each rule needs engine and rule_id")
            engine, ident = row["engine"], rule_id(row["rule_id"])
            if not isinstance(engine, str) or engine not in ENGINES or not ident:
                raise ValueError(f"{name}: invalid engine or rule ID")
            pair = engine, ident
            if pair in result:
                raise ValueError(f"{name}: engine and rule ID already assigned")
            result[pair] = name
            engines.add(engine)
            ids.add(ident)
        if len(engines) < 2 or len(ids) < 2:
            raise ValueError(f"{name}: expected different IDs from at least two engines")
    return result


def read_aliases(path: Path) -> RuleAliases:
    if not path.is_file():
        raise ValueError("expected a local JSON file with rule aliases")
    with path.open("rb") as f:
        return parse_aliases(f.read(MAX_BYTES + 1))
