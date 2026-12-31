"""Windows-only extensions, keeping the generic Sigma matcher independent."""
import base64
import hashlib
import operator
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from analizator.detect.sigma_rule import Event, Matcher, Unsupported, _wild, condition, selection
from analizator.native_core import kernel

_field_refs = kernel("FieldRefs")

ALIASES = {
    "CategoryName": "Category Name", "DetectionUser": "Detection User", "DomainName": "SubjectDomainName",
    "Feature_Name": "Feature Name", "image": "Image", "Imphash": "Hashes", "JobTitle": "name",
    "New_Value": "New Value", "Old_Value": "Old Value", "OriginalFilename": "OriginalFileName",
    "query": "Query", "SAMAccountName": "SamAccountName", "service": "Service", "SeverityID": "Severity ID",
    "SeverityName": "Severity Name", "sha1": "Hashes_sha1", "Source_Name": "Source Name",
    "SysmonVersion": "Version", "TaskDate": "TaskContent", "ThreatName": "Threat Name",
    "Url": "url", "WindowsDefenderProcessName": "Process Name",
}
CODECS = {"wide": "utf-16-le", "utf16le": "utf-16-le", "utf16be": "utf-16-be", "utf16": "utf-16-le"}


def _items(x: Any) -> list[str]:
    return [str(v) for v in (x if isinstance(x, list) else [x]) if v is not None]


def _reference(name: str, mods: list[str], values: list[Any], native: bool) -> Matcher:
    ops = [m for m in mods if m not in ("all", "cased", "fieldref", "equalsfield")]
    if ops not in ([], ["contains"], ["startswith"], ["endswith"], ["endswithfield"]):
        raise Unsupported("invalid fieldref modifiers")
    if not all(isinstance(v, str) and v for v in values):
        raise Unsupported("expected field names")
    mode = {"contains": 1, "startswith": 2, "endswith": 3, "endswithfield": 3}[ops[0]] if ops else 0
    exact_case = "cased" in mods or (native and not ops)
    compiled = _field_refs(name, values, mode, exact_case, "all" in mods) if _field_refs and values else None

    def compare(x: str, y: str) -> bool:
        if native and not ops:
            return x == y
        if "cased" not in mods:
            x, y = (x.lower(), y.lower()) if native else (x.casefold(), y.casefold())
        if not ops:
            return x == y
        if ops[0] == "contains":
            return y in x
        return x.startswith(y) if ops[0] == "startswith" else x.endswith(y)

    def match(e: Event) -> bool:
        if compiled is not None:
            result = compiled(e)
            if result is not None:
                return result
        left = _items(e.get(name))
        combine = all if "all" in mods else any
        return combine(any(compare(x, y) for x in left for y in _items(e.get(ref))) for ref in values)

    return match


def _unsigned(text: str) -> int | None:
    """Parse decimal usize as on 64-bit Hayabusa, without converting unbounded integers."""
    digits = text.removeprefix("+")
    if not digits.isascii() or not digits.isdecimal():
        return None
    digits = digits.lstrip("0") or "0"
    if len(digits) > 20:
        return None
    number = int(digits)
    return number if number < 1 << 64 else None


def _hayabusa_numeric(name: str, mods: list[str], values: list[Any]) -> Matcher:
    comparisons = {"lt": operator.lt, "lte": operator.le, "gt": operator.gt, "gte": operator.ge}
    ops = [m for m in mods if m != "all"]
    if len(ops) != 1 or ops[0] not in comparisons:
        raise Unsupported("invalid numeric modifiers")
    bounds = []
    for value in values:
        number = _unsigned(str(value))
        if number is None:
            raise Unsupported("expected unsigned 64-bit decimal threshold")
        bounds.append(number)
    compare = comparisons[ops[0]]
    # For monotone comparisons the strictest bound covers all, the loosest covers any.
    greater = ops[0] in ("gt", "gte")
    limit = max(bounds) if greater == ("all" in mods) else min(bounds)

    def match(event: Event) -> bool:
        return any((n := _unsigned(text)) is not None and compare(n, limit)
                   for text in _items(event.get(name)))

    return match


def _windash(name: str, mods: list[str], values: list[Any]) -> Matcher:
    # Hayabusa marks option prefixes before applying contains/startswith/endswith.
    ops = [m for m in mods if m not in ("all", "cased", "windash")]
    if ops not in ([], ["contains"], ["startswith"], ["endswith"]):
        raise Unsupported("invalid windash modifiers")
    checks: list[Callable[[str], re.Match[str] | None]] = []
    for value in values:
        if not isinstance(value, str):
            raise Unsupported("windash requires text")
        rx = _wild(value, "cased" in mods, option_prefixes="/-–—―")
        if ops == ["endswith"]:
            rx = re.compile(rx.pattern + r"\Z", rx.flags)
        if not ops:
            checks.append(rx.fullmatch)
        elif ops == ["startswith"]:
            checks.append(rx.match)
        else:
            checks.append(rx.search)

    def match(event: Event) -> bool:
        items = _items(event.get(name))
        combine = all if "all" in mods else any
        return combine(any(check(item) for item in items) for check in checks)

    return match


def _offset_fragments(raw: bytes) -> list[str]:
    # Drop both edge sextets that depend on bytes outside the search string.
    fragments = []
    for n in range(3):
        encoded = base64.b64encode(bytes(n) + raw).decode("ascii")
        fragment = encoded[(8 * n + 5) // 6:8 * (n + len(raw)) // 6]
        if not fragment:
            raise Unsupported("base64offset literal too short")
        fragments.append(fragment)
    return fragments


def _encoded(name: str, mods: list[str], value: Any, native: bool) -> Matcher:
    if not isinstance(value, str) or not value or "*" in value or "?" in value:
        raise Unsupported("encoding requires literal text")
    ops = [m for m in mods if m not in ("all", "cased")]
    # Hayabusa combines the encoding and contains modifiers independently of order.
    hay_contains = native and "contains" in mods
    if hay_contains:
        ops = sorted(ops, key=lambda m: 0 if m in CODECS else 2 if m == "contains" else 1)
    codec = ops.pop(0) if ops[0] in CODECS else ""
    raw = value.encode(CODECS.get(codec, "utf-8"))
    both_orders = hay_contains and codec == "utf16" and ops == ["base64offset", "contains"]
    if codec == "utf16" and not both_orders:
        raw = b"\xff\xfe" + raw
    if hay_contains and ops == ["base64", "contains"]:
        needle = base64.b64encode(raw).decode("ascii").rstrip("=").lower()
        return lambda e: any(needle in x.lower() for x in _items(e.get(name)))
    if ops == ["base64offset", "contains"]:
        fragments = _offset_fragments(raw)
        if both_orders:
            fragments.extend(_offset_fragments(value.encode("utf-16-be")))
        return lambda e: any(f in x for x in _items(e.get(name)) for f in fragments)
    if ops and ops[0] == "base64" and ops[1:] in ([], ["contains"], ["startswith"], ["endswith"]):
        return selection({"|".join([name, "cased", *ops[1:]]): base64.b64encode(raw).decode("ascii")})
    raise Unsupported("unsupported encoding pipeline")


Patterns = tuple[re.Pattern[str], ...]
Resolver = Callable[[str], Patterns]


def read_patterns(root: Path, key: str) -> tuple[str, Patterns]:
    """Only permit local lists directly under config/regex in the selected rule pack."""
    path = root / key
    if (path.parent.parent.is_symlink() or path.parent.is_symlink() or path.is_symlink()
            or not path.is_file() or path.stat().st_size > 1 << 20):
        raise Unsupported(f"missing, linked or oversized pattern list: {key}")
    raw = path.read_bytes()
    lines = raw.decode("utf-8-sig").splitlines()
    if not lines or len(lines) > 4096 or any(len(line) > 4096 for line in lines):
        raise Unsupported(f"empty or oversized pattern list: {key}")
    patterns = []
    for number, line in enumerate(lines, 1):
        # Rust permits .* before the inline flag. Search already allows any prefix.
        if line.startswith(".*(?i)"):
            line = line[2:]
        try:
            patterns.append(re.compile(line))
        except re.error as exc:
            raise Unsupported(f"{key} line {number}: {exc}") from exc
    return hashlib.sha256(raw).hexdigest(), tuple(patterns)


def _special(name: str, kind: str, value: Any, resolve: Resolver | None) -> Matcher:
    if kind == "min_length":
        if type(value) is not int or not 0 <= value < 2**63:
            raise Unsupported("expected nonnegative integer min_length")
        return lambda e: any(len(item.encode("utf-8")) >= value for item in _items(e.get(name)))
    if kind not in ("regexes", "allowlist") or not resolve or not isinstance(value, str):
        raise Unsupported(f"unsupported field condition: {kind}")
    key = value.replace(chr(92), "/").removeprefix("./").removeprefix("rules/")
    if not re.fullmatch(r"config/regex/[A-Za-z0-9_-][A-Za-z0-9_.-]*[.]txt", key):
        raise Unsupported("expected config/regex/<name>.txt")
    patterns = resolve(key)

    def match(event: Event) -> bool:
        found = any(rx.search(item) for item in _items(event.get(name)) for rx in patterns)
        return not found if kind == "allowlist" else found

    return match


def _field(key: str, value: Any, resolve: Resolver | None = None, *, native: bool = False) -> Matcher:
    name, *mods = key.split("|")
    if "neq" in mods:
        if not name or isinstance(value, dict):
            raise Unsupported("neq requires a named field and scalar values")
        if not native and (mods.count("neq") != 1 or isinstance(value, list)):
            raise Unsupported("neq requires one named field and one scalar")
        if isinstance(value, list) and any(v is None or isinstance(v, (list, dict)) for v in value):
            raise Unsupported("expected non-null scalar values for neq")
        # Hayabusa negates the combined selection once, including lists with all.
        mods = [m for m in mods if m != "neq"]
        positive = _field("|".join([name, *mods]), value, resolve, native=native)
        return lambda e: not positive(e)
    if native and "exists" in mods:
        if not name or mods != ["exists"] or str(value).lower() not in ("true", "false"):
            raise Unsupported("expected a boolean for exists")
        want = str(value).lower() == "true"
        return lambda e: (e.get(name) is not None) == want
    if name and not mods and isinstance(value, dict) and value:
        checks = [_field(name, v, resolve, native=True) if native and k == "value" and not isinstance(v, (dict, list))
                  else _special(name, k, v, resolve) for k, v in value.items()]
        return lambda e: all(check(e) for check in checks)
    if name and not mods and isinstance(value, list) and value and all(isinstance(v, dict) for v in value):
        alternatives = [_field(name, v, resolve, native=native) for v in value]
        return lambda e: any(check(e) for check in alternatives)
    vals = value if isinstance(value, list) else [value]
    if not vals or any(isinstance(v, (dict, list)) for v in vals):
        raise Unsupported("empty or nested value")
    if native and name and not mods and None in vals:
        others = [v for v in vals if v is not None]
        if not others:
            return lambda e: e.get(name) is None
        check_other = selection({name: others})
        return lambda e: e.get(name) is None or check_other(e)
    if native and "contains" in mods and ("base64" in mods or "base64offset" in mods):
        if len(mods) > 3:
            raise Unsupported("too many Hayabusa encoding modifiers")
        if "cased" in mods or "all" in mods:
            # MatchPlan falls back to wildcards. Encoding pipes do not transform
            # the original pattern on this path (Hayabusa default_matcher.rs).
            flag = "cased" if "cased" in mods else "all"
            return selection({f"{name}|contains|{flag}": value})
    if native and "windash" in mods:
        return _windash(name, mods, vals)
    if {"fieldref", "equalsfield", "endswithfield"}.intersection(mods):
        return _reference(name, mods, vals, native)
    if ("base64offset" in mods or set(mods).intersection(CODECS)
            or (native and "base64" in mods and "contains" in mods)):
        checks = [_encoded(name, mods, v, native) for v in vals]
        combine = all if "all" in mods else any
        return lambda e: combine(check(e) for check in checks)
    if set(mods).intersection(("lt", "lte", "gt", "gte")):
        if native:
            return _hayabusa_numeric(name, mods, vals)
        check = selection({key: value})

        def numeric(e: Event) -> bool:
            return any(check({name: float(x)}) for x in _items(e.get(name))
                       if re.fullmatch(r"[+-]?[0-9]+(?:\.[0-9]+)?", x))

        return numeric
    return selection({key: value})


def _selection(body: Any, resolve: Resolver | None, native: bool) -> Matcher:
    if isinstance(body, dict):
        if not body:
            raise Unsupported("empty selection")
        parts = [_field(str(k), v, resolve, native=native) for k, v in body.items()]
        return lambda e: all(p(e) for p in parts)
    if isinstance(body, list) and body and all(isinstance(p, dict) for p in body):
        alternatives = [_selection(p, resolve, native) for p in body]
        return lambda e: any(p(e) for p in alternatives)
    return selection(body)


def compile_windows(det: dict[str, Any], resolve: Resolver | None = None, *, native: bool = False) -> Matcher:
    expr = det.get("condition")
    if isinstance(expr, list) and all(isinstance(c, str) for c in expr):
        expr = " or ".join(f"({c})" for c in expr)
    if not isinstance(expr, str):
        raise Unsupported("missing condition")
    return condition(expr, {str(k): _selection(v, resolve, native) for k, v in det.items() if k != "condition"})


class MissingExpansion(Unsupported):
    """A rule needs a local parameter list that is not available."""


def expand(body: Any, lists: dict[str, list[str]]) -> Any:
    """Resolve local %names% without interpreting rule values as filesystem paths."""
    if isinstance(body, list):
        return [expand(item, lists) for item in body]
    if not isinstance(body, dict):
        return body
    result: Event = {}
    for key, raw in body.items():
        parts = str(key).split("|")
        if "expand" not in parts[1:]:
            if key in result:
                raise Unsupported("conflicting expanded fields")
            result[key] = expand(raw, lists)
            continue
        name = "|".join([parts[0], *(m for m in parts[1:] if m != "expand")])
        if name in result:
            raise Unsupported("conflicting expanded fields")
        out: list[str] = []
        size = 0
        for value in raw if isinstance(raw, list) else [raw]:
            if not isinstance(value, str):
                raise Unsupported("expected placeholder text")
            tokens = set(re.findall(r"%([\w.-]+)%", value))
            if len(tokens) != 1:
                raise Unsupported("expected one expand placeholder per value")
            token = tokens.pop()
            if not lists.get(token):
                raise MissingExpansion(f"missing or empty config/expand/{token}.txt")
            marker = f"%{token}%"
            count = value.count(marker)
            for item in lists[token]:
                size += len(value) + count * (len(item) - len(marker))
                if size > 1 << 20 or len(out) >= 10000:
                    raise Unsupported("expanded selection too large")
                out.append(value.replace(marker, item))
        result[name] = out
    return result


def selection_ids(det: Event) -> set[str]:
    """Index literal IDs from a required selection, never an optional or negated one."""
    expr = det.get("condition")
    if not isinstance(expr, str):
        return set()
    # Restrict the optimization to a flat conjunction with a positive first term.
    match = re.fullmatch(r"\s*([\w.-]+)(?:\s+and\s+(?:not\s+)?[\w.-]+)*\s*", expr, re.I)
    if not match:
        return set()
    first = det.get(match[1])
    if not isinstance(first, dict):
        return set()
    raw = first.get("EventID")
    values = raw if isinstance(raw, list) else [raw]
    if not all(str(value).isdecimal() for value in values):
        return set()
    return {str(value) for value in values}
