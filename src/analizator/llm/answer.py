# FILE: src/analizator/llm/answer.py
"""Model reply -> checked Answer (SPEC §7.6).

The reply is untrusted text. References to records the model was not given and ATT&CK ids
outside the offline catalogue are dropped and listed; a claim with no remaining reference is
marked unverified. Strings are cleaned for display (no control or bidi characters).
"""
import json
import re
import unicodedata
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from typing import Any

from analizator.llm.context import Context

TID = re.compile(r"^T\d{4}(?:\.\d{3})?$")
TEXT_LIMIT = 20_000
ITEM_LIMIT = 2_000


@dataclass(frozen=True)
class Claim:
    text: str
    refs: list[str]
    verified: bool


@dataclass(frozen=True)
class Technique:
    tid: str
    name: str
    reason: str
    refs: list[str]


@dataclass(frozen=True)
class Answer:
    answer: str
    claims: list[Claim] = field(default_factory=list)
    attack: list[Technique] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)
    dropped_refs: list[str] = field(default_factory=list)
    dropped_tids: list[str] = field(default_factory=list)
    parse_error: str | None = None

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


def clean(text: Any, limit: int = ITEM_LIMIT) -> str:
    """Display-safe text: keeps newlines and tabs, drops other control/format characters."""
    s = text if isinstance(text, str) else json.dumps(text, ensure_ascii=False)
    out = "".join(c for c in s if c in "\n\t" or unicodedata.category(c) not in
                  ("Cc", "Cf", "Cs", "Co", "Zl", "Zp"))
    return out if len(out) <= limit else out[:limit] + " [...]"


def _list(v: Any) -> list[Any]:
    return v if isinstance(v, list) else []


def _refs(v: Any, known: set[str], dropped: list[str]) -> list[str]:
    out: list[str] = []
    for r in _list(v):
        r = clean(r, 40).strip()
        if r in known:
            if r not in out:
                out.append(r)
        elif r and r not in dropped:
            dropped.append(r)
    return out


def _no_constants(name: str) -> Any:
    raise ValueError(f"non-standard JSON constant {name}")


def parse(text: str, ctx: Context, technique_name: Callable[[str], str | None]) -> Answer:
    """technique_name(tid) -> name, or None when the id is not in the offline catalogue."""
    try:
        doc = json.loads(text, parse_constant=_no_constants)
        if not isinstance(doc, dict):
            raise ValueError("not a JSON object")
    except ValueError as e:
        return Answer(answer=clean(text, TEXT_LIMIT), parse_error=f"reply is not valid JSON: {e}")
    known, dropped, bad_tids = ctx.refs, list[str](), list[str]()
    claims = []
    for c in _list(doc.get("claims")):
        if isinstance(c, dict) and isinstance(c.get("text"), str):
            refs = _refs(c.get("refs"), known, dropped)
            claims.append(Claim(clean(c["text"]), refs, bool(refs)))
    attack = []
    for t in _list(doc.get("attack")):
        if not isinstance(t, dict):
            continue
        tid = clean(t.get("technique", ""), 20).strip().upper()
        name = technique_name(tid) if TID.match(tid) else None
        if name is None:
            if tid and tid not in bad_tids:
                bad_tids.append(tid)
            continue
        attack.append(Technique(tid, name, clean(t.get("reason", "")),
                                _refs(t.get("refs"), known, dropped)))
    gaps = [clean(g) for g in _list(doc.get("gaps")) if isinstance(g, str)]
    return Answer(clean(doc.get("answer", ""), TEXT_LIMIT), claims, attack, gaps, dropped, bad_tids)
