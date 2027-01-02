# FILE: src/analizator/detect/sigma_rule.py
"""Sigma rule engine, a strict subset (T-042e1): selections, modifiers, condition expressions.

Supported: field maps (AND of fields, OR of values), lists of maps (OR), keyword lists (any string
of the event), modifiers contains/startswith/endswith/all/re (i, m, s)/cased/exists/windash/lt/lte/
gt/gte/cidr/base64, wildcards * and ?, null; conditions with and/or/not, parentheses, `1 of`/`all of` a name
pattern or `them`. Anything else (aggregations `| count`, `near`, expand/base64offset modifiers)
makes the rule Unsupported with the reason: such a rule is reported as skipped, never half-applied.
Matching is case-insensitive unless `cased` or `re` say otherwise (Sigma specification 2.0).
"""
import base64
import fnmatch
import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from analizator.native_core import kernel

# The class-based glob API is kept out of the hot path until its PyO3 ABI is
# validated on all supported CPython interpreters; literals and conditions
# retain their existing native integration.
_SigmaGlob = None


_literals = kernel("Literals")
_logic = kernel("Condition")

Event = dict[str, Any]
Matcher = Callable[[Event], bool]
_MODS = {"contains", "startswith", "endswith", "all", "re", "i", "m", "s", "cased", "exists", "windash",
         "lt", "lte", "gt", "gte", "cidr", "base64"}
_TOKEN = re.compile(r"\s*(\(|\)|1\s+of\b|all\s+of\b|any\s+of\b|[\w*.-]+)", re.I)


class Unsupported(ValueError):
    pass


@dataclass(slots=True)
class Rule:
    id: str
    title: str
    level: str
    status: str
    logsource: dict[str, str]
    tags: list[str]
    match: Matcher = field(repr=False)
    path: str = ""

    @property
    def attack(self) -> tuple[str, ...]:
        return tuple(t.split(".", 1)[1].upper() for t in self.tags
                     if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t, re.I))


def _wild(v: str, cased: bool, *, option_prefixes: str = "") -> re.Pattern[str]:
    """Sigma wildcard string (* ? with \\ escapes) as an anchored regex.

    Event text is hostile. Each inner `*` is an atomic lazy group ending at the first occurrence of
    the next literal, so a near miss costs linear time instead of len(text) ** number of stars."""
    def word(c: str) -> bool:
        return c.isalnum() or c == "_"

    parts: list[list[str]] = [[]]
    i = 0
    while i < len(v):
        out = parts[-1]
        c = v[i]
        if c == "\\" and i + 1 < len(v) and v[i + 1] in "*?\\":
            out.append(re.escape(v[i + 1]))
            i += 2
            continue
        if (c in option_prefixes and (i == 0 or not word(v[i - 1]))
                and i + 1 < len(v) and word(v[i + 1])):
            out.append("[" + re.escape(option_prefixes) + "]")
        elif c == "*":
            parts.append([])
        else:
            out.append("." if c == "?" else re.escape(c))
        i += 1
    first, *rest = ("".join(p) for p in parts)
    if rest:
        first += "".join(f"(?>.*?{p})" for p in rest[:-1] if p) + ".*" + rest[-1]
    return re.compile(first, re.S | (0 if cased else re.I))


def _value_matcher(v: Any, mods: list[str]) -> Callable[[Any], bool]:
    cased = "cased" in mods
    if "cidr" in mods:
        if not isinstance(v, str) or "/" not in v:
            raise Unsupported("expected a CIDR network")
        try:
            network = ipaddress.ip_network(v, strict=False)
        except ValueError as exc:
            raise Unsupported("invalid CIDR network") from exc

        def in_network(x: Any) -> bool:
            try:
                return isinstance(x, str) and ipaddress.ip_address(x) in network
            except ValueError:
                return False

        return in_network
    if "base64" in mods:
        if not isinstance(v, str) or "*" in v or "?" in v:
            raise Unsupported("base64 requires a literal string")
        v = base64.b64encode(v.encode("utf-8")).decode("ascii")
        cased = True
    if v is None:
        return lambda x: x is None or x == ""
    if any(m in mods for m in ("lt", "lte", "gt", "gte")):
        op = next(m for m in mods if m in ("lt", "lte", "gt", "gte"))
        num = float(v)
        cmp = {"lt": num.__gt__, "lte": num.__ge__, "gt": num.__lt__, "gte": num.__le__}[op]
        return lambda x: isinstance(x, (int, float)) and not isinstance(x, bool) and cmp(float(x))
    s = str(v).lower() if isinstance(v, bool) else str(v)
    if "re" in mods:
        flags = (re.I if "i" in mods else 0) | (re.M if "m" in mods else 0) | (re.S if "s" in mods else 0)
        rx = re.compile(s, flags)
        return lambda x: x is not None and rx.search(str(x)) is not None
    if "windash" in mods:
        alts = {s, s.replace("-", "/", 1) if s.startswith("-") else s, s.replace("/", "-", 1) if s.startswith("/") else s}
        subs = [_value_matcher(a, [m for m in mods if m != "windash"]) for a in alts]
        return lambda x: any(f(x) for f in subs)
    pat = s
    if "contains" in mods:
        pat = f"*{s}*"
    elif "startswith" in mods:
        pat = f"{s}*"
    elif "endswith" in mods:
        pat = f"*{s}"
    if _SigmaGlob and pat.isascii():
        try:
            glob = _SigmaGlob(pat, cased)
        except ValueError:
            pass  # Rust regex compilation budget exceeded. Keep the existing linear matcher.
        else:
            fallback = _wild(pat, cased)

            def matches_glob(x: Any) -> bool:
                if x is None:
                    return False
                text = str(x)
                return glob.matches(text) if text.isascii() else fallback.fullmatch(text) is not None

            return matches_glob
    rx = _wild(pat, cased)
    return lambda x: x is not None and rx.fullmatch(str(x)) is not None


def _plain_literals(values: list[Any]) -> bool:
    return all(type(v) is str and v.isascii() and not any(c in v for c in "*?\\") for v in values)


def _field(spec: str, values: Any) -> Matcher:
    name, *mods = spec.split("|")
    bad = [m for m in mods if m not in _MODS]
    if bad:
        raise Unsupported(f"modifier {bad[0]}")
    if "cidr" in mods and mods not in (["cidr"], ["cidr", "all"]):
        raise Unsupported("unsupported cidr combination")
    if "base64" in mods:
        ops = [m for m in mods if m not in ("all", "cased")]
        if ops not in (["base64"], ["base64", "contains"], ["base64", "startswith"], ["base64", "endswith"]):
            raise Unsupported("unsupported base64 combination")
    if "exists" in mods:
        want = bool(values)
        return lambda e: (name in e and e[name] not in (None, "")) == want
    vals = values if isinstance(values, list) else [values]
    if not vals:
        raise Unsupported(f"empty value list for {name}")
    fs = [_value_matcher(v, mods) for v in vals]
    reduce_hits = all if "all" in mods else any
    compiled = None
    if (_literals and set(mods) <= {"all", "cased", "contains", "startswith", "endswith"}
            and _plain_literals(vals)):
        mode = next((i for i, key in enumerate(("contains", "startswith", "endswith"), 1) if key in mods), 0)
        compiled = _literals(vals, mode, "cased" in mods, "all" in mods)

    def match(e: Event) -> bool:
        value = e.get(name)
        if compiled is not None:
            result = compiled(value)
            if result is not None:
                return result
        return reduce_hits(_any_value(value, f) for f in fs)

    return match


def _any_value(x: Any, f: Callable[[Any], bool]) -> bool:
    return any(f(i) for i in x) if isinstance(x, list) else f(x)


def _keywords(words: list[Any]) -> Matcher:
    fs = [_value_matcher(w, ["contains"]) for w in words if not isinstance(w, (dict, list))]
    if len(fs) != len(words):
        raise Unsupported("mixed keyword list")
    search = None
    if _literals and hasattr(_literals, "keywords") and _plain_literals(words):
        search = _literals(words, 1, False, False).keywords

    def match(e: Event) -> bool:
        strings = _strings(e)
        if search is not None:
            result = search(strings)
            if result is not None:
                return result
        return any(f(s) for s in strings for f in fs)

    return match


def _strings(e: Event) -> list[str]:
    return [v for v in e.values() if isinstance(v, str)]


def selection(body: Any) -> Matcher:
    if isinstance(body, dict):
        parts = [_field(str(k), v) for k, v in body.items()]
        return lambda e: all(p(e) for p in parts)
    if isinstance(body, list) and body and all(isinstance(x, dict) for x in body):
        alts = [selection(x) for x in body]
        return lambda e: any(a(e) for a in alts)
    if isinstance(body, list) and body:
        return _keywords(body)
    if isinstance(body, (str, int)):
        return _keywords([body])
    raise Unsupported("unknown selection shape")


def _tokens(text: str) -> list[str]:
    out, pos = [], 0
    while pos < len(text):
        if text[pos].isspace():
            pos += 1
            continue
        m = _TOKEN.match(text, pos)
        if m is None or m.end() == pos:
            raise Unsupported(f"cannot parse condition {text!r}")
        t = m.group(1)
        low = re.sub(r"\s+", " ", t.lower())
        out.append(low if low in ("and", "or", "not", "(", ")", "1 of", "all of", "any of") else t)
        pos = m.end()
    return out


def condition(text: str, sels: dict[str, Matcher]) -> Matcher:
    if "|" in text or re.search(r"\bnear\b", text, re.I):
        raise Unsupported("aggregation or near condition")
    toks = _tokens(text)
    pos = 0
    # Emit postfix operators only after their operands. The same parser
    # validates the expression and builds the Python fallback.
    program: list[tuple[int, int]] = []
    tests: list[Matcher] = []
    compiler = _logic

    def leaf(matcher: Matcher) -> Matcher:
        nonlocal compiler
        # Repeated wildcards can expand a short expression into many tests.
        # Bound only the extra compilation buffer, never the rule evaluation.
        if compiler and len(program) >= 4096:
            compiler = None
            program.clear()
            tests.clear()
        if compiler:
            program.append((0, len(tests)))
            tests.append(matcher)
        return matcher

    def combine(ms: list[Matcher], require_all: bool) -> Matcher:
        if len(ms) == 1:
            return ms[0]
        if compiler:
            program.append((2 if require_all else 3, len(ms)))
        return (lambda e: all(m(e) for m in ms)) if require_all else (lambda e: any(m(e) for m in ms))

    def group(names: str) -> list[Matcher]:
        keys = list(sels) if names == "them" else [k for k in sels if fnmatch.fnmatchcase(k, names)]
        if not keys:
            raise Unsupported(f"no selection matches {names!r}")
        return [leaf(sels[k]) for k in keys]

    def atom() -> Matcher:
        nonlocal pos
        if pos >= len(toks):
            raise Unsupported("condition ends early")
        t = toks[pos]
        pos += 1
        if t == "(":
            m = expr()
            if pos >= len(toks) or toks[pos] != ")":
                raise Unsupported("unbalanced parentheses")
            pos += 1
            return m
        if t == "not":
            inner = atom()
            if compiler:
                program.append((1, 1))
            return lambda e: not inner(e)
        if t in ("1 of", "any of", "all of"):
            if pos >= len(toks):
                raise Unsupported("'of' without a name")
            ms = group(toks[pos])
            pos += 1
            return combine(ms, t == "all of")
        if t not in sels:
            raise Unsupported(f"unknown selection {t!r}")
        return leaf(sels[t])

    def conj() -> Matcher:
        nonlocal pos
        ms = [atom()]
        while pos < len(toks) and toks[pos] == "and":
            pos += 1
            ms.append(atom())
        return combine(ms, True)

    def expr() -> Matcher:
        nonlocal pos
        ms = [conj()]
        while pos < len(toks) and toks[pos] == "or":
            pos += 1
            ms.append(conj())
        return combine(ms, False)

    m = expr()
    if pos != len(toks):
        raise Unsupported(f"trailing tokens in condition {text!r}")
    if compiler and len(program) > 1:
        plan = compiler(program)
        predicates = tuple(tests)
        program.clear()
        tests.clear()
        return lambda e: plan.evaluate(predicates, e)
    return m


def compile_rule(doc: Any, path: str = "") -> Rule:
    if not isinstance(doc, dict) or not isinstance(doc.get("detection"), dict):
        raise Unsupported("not a Sigma detection rule")
    det = dict(doc["detection"])
    cond = det.pop("condition", None)
    det.pop("timeframe", None)
    if isinstance(cond, list):
        cond = " or ".join(f"({c})" for c in cond)
    if not isinstance(cond, str):
        raise Unsupported("missing condition")
    sels = {str(k): selection(v) for k, v in det.items()}
    raw_ls = doc.get("logsource")
    ls: dict[Any, Any] = raw_ls if isinstance(raw_ls, dict) else {}
    return Rule(str(doc.get("id", "")), str(doc.get("title", ""))[:300], str(doc.get("level", "medium")),
                str(doc.get("status", "")), {k: str(v).lower() for k, v in ls.items() if k in ("product", "category", "service")},
                [str(t) for t in doc.get("tags", []) if isinstance(t, str)], condition(cond, sels), path)
