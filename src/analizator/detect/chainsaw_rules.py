"""Chainsaw EVTX filter subset over normalized single events."""
import json
import math
import operator
import re
from collections.abc import Callable, Iterable
from decimal import ROUND_HALF_UP, Context, Decimal
from typing import Any

from analizator.detect.sigma_rule import Event, Matcher, Unsupported

SYSTEM = {"Provider": "Provider_Name", "Provider_attributes.Name": "Provider_Name",
          "Computer": "Computer", "EventRecordID": "EventRecordID", "EventID": "EventID",
          "Channel": "Channel", "Level": "Level", "Version": "Version",
          "Security_attributes.UserID": "SecurityUserID", "Execution_attributes.ProcessID": "ExecutionProcessID",
          "Execution_attributes.ThreadID": "ExecutionThreadID", "Keywords": "Keywords", "Task": "Task",
          "Opcode": "Opcode", "Provider_attributes.Guid": "ProviderGuid",
          "Provider_attributes.EventSourceName": "EventSourceName",
          "TimeCreated_attributes.SystemTime": "SystemTime", "TimeCreated": "SystemTime",
          "EventID_attributes.Qualifiers": "Qualifiers", "Correlation_attributes.ActivityID": "ActivityID",
          "Correlation_attributes.RelatedActivityID": "RelatedActivityID"}


COMPARE = {"=": operator.eq, "==": operator.eq, ">": operator.gt, "<": operator.lt,
           ">=": operator.ge, "<=": operator.le, "!=": operator.ne}


def number_test(op: str, target: str) -> Callable[[Any], bool]:
    compare = COMPARE[op]
    number = Decimal(target)

    def test(value: Any) -> bool:
        raw = str(value)
        return bool(re.fullmatch(r"[+-]?[0-9]+(?:\.[0-9]+)?", raw)) and compare(Decimal(raw), number)

    return test


def field_name(key: str) -> str:
    if key.startswith("Event.System.") and key[13:] in SYSTEM:
        return SYSTEM[key[13:]]
    if re.fullmatch(r"Event\.(?:EventData|UserData)\.[\w# -]+(?:\.[\w# -]+)*", key):
        return key
    raise Unsupported(f"unmapped EVTX field: {key}")


_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def _float_test(op: str, target: float) -> Callable[[Any], bool]:
    # Tau compares two f64 operands. Re-parsing their display text loses exponents.
    if not math.isfinite(target):
        raise Unsupported("non-finite Tau threshold")
    compare = COMPARE[op]
    return lambda x: isinstance(x, float) and math.isfinite(x) and compare(x, target)


def _tau_string(value: Any) -> str:
    """Rust Display for the scalar values accepted by Tau str()."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if not isinstance(value, float):
        return str(value)
    if not math.isfinite(value):
        return "NaN" if math.isnan(value) else str(value)
    text = repr(value)
    if "e" in text:
        return format(Decimal(text), "f")
    if text.endswith(".0"):
        return text[:-2]
    # At k decimal places a reduced fraction is exactly halfway only if its
    # denominator is 2**(k+1). Rust breaks such ties away from zero.
    places = len(text.partition(".")[2])
    if value.as_integer_ratio()[1] == 1 << (places + 1):
        ctx = Context(prec=20, rounding=ROUND_HALF_UP)
        rounded = Decimal.from_float(value).quantize(Decimal(text), context=ctx)
        if float(rounded) == value:
            return format(rounded, "f")
    return text


def _value(value: Any, modifier: str) -> Callable[[Any], bool]:
    if value is None:
        return lambda x: x is None
    if modifier == "str" and isinstance(value, (bool, int, float)):
        expected = _tau_string(value)
        return lambda x: x == expected
    if isinstance(value, bool):
        return lambda x: x is value or str(x).lower() == str(value).lower()
    if isinstance(value, float):
        return _float_test("==", value)
    if type(value) is int:
        return lambda x: str(x) == str(value)
    if not isinstance(value, str):
        raise Unsupported("expected text or integer")
    real = re.fullmatch(
        r"(>=|<=|==|>|<|=)\s*([+-]?(?:[0-9]+\.[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?)", value
    )
    if real:
        if modifier == "str":
            raise Unsupported("numeric comparison on Tau string cast")
        return _float_test(real[1], float(real[2]))
    integer = re.fullmatch(r"(>=|<=|==|>|<|=)\s*([+-]?[0-9]+)", value)
    if integer:
        if modifier == "str":
            raise Unsupported("numeric comparison on Tau string cast")
        check = number_test(integer[1], integer[2])
        return lambda x: not isinstance(x, float) and check(x)
    folded = value.startswith("i")
    pattern = value[1:] if folded else value
    if pattern.startswith("?"):
        try:
            rx = re.compile(pattern[1:], re.I if folded else 0)
        except re.error as exc:
            raise Unsupported("invalid regex") from exc
        return lambda x: x is not None and rx.search(str(x)) is not None
    # Tau removes at most one star per edge. Quoted patterns are exact.
    left, right = pattern.startswith("*"), pattern.endswith("*")
    if left or right:
        word = pattern.removeprefix("*").removesuffix("*")
    elif len(pattern) >= 2 and pattern[0] in ("'", '"') and pattern[0] == pattern[-1]:
        word = pattern[1:-1]
    elif pattern.startswith((">", "<", "=", "!", "'", '"')):
        raise Unsupported("unsupported Tau matcher")
    else:
        word = pattern
    if folded:
        # identifier.rs lowercases the needle before the ASCII-only Aho-Corasick search.
        word = word.lower()

    def compare(x: Any) -> bool:
        if x is None:
            return False
        text = str(x)
        if folded:
            text = text.lower() if text.isascii() else text.translate(_ASCII_LOWER)
        if left and right:
            return word in text
        if left:
            return text.endswith(word)
        if right:
            return text.startswith(word)
        return text == word

    return compare


_MISSING = object()
_INVALID = object()
Test = Callable[[Event], bool | None]
Read = Callable[[Event], Any]
_CAST = r"(int|flt|str)\(\s*([^()]+?)\s*\)"
_COMPARE = re.compile(_CAST + r"\s*(==|>=|<=|>|<)\s*(?:" + _CAST + r"|(-?\d+(?:\.\d+)?))")
_REVERSED = re.compile(r"(-?\d+(?:\.\d+)?)\s*(==|>=|<=|>|<)\s*" + _CAST)
_FIELD = re.compile(r"(all|of|not|int|flt|str)\(\s*([^(),]+?)\s*(?:,\s*(\d+)\s*)?\)")


def tau_fields(data: Event, fields: Event) -> Event:
    """Preserve XML namespaces even when data and system nodes share a name."""
    result = {k: fields[k] for k in ("EventID", "EventRecordID", "Provider_Name", "Computer", "Channel",
                                     "SecurityUserID", "ExecutionProcessID", "ExecutionThreadID", "Level")
              if fields.get(k) is not None}
    # The display record uses an empty fallback even when Security has no UserID.
    # An explicit empty attribute is restored by the typed System overlay below.
    if result.get("SecurityUserID") == "":
        result.pop("SecurityUserID")
    for key, value in (data.get("system_fields") or {}).items():
        numeric = key in ("Task", "Version", "Opcode") and re.fullmatch(r"[0-9]{1,10}", str(value))
        result[key] = int(value) if numeric else value
    for attr, item in (data.get("tau_system") or {}).items():
        if attr in SYSTEM:
            result[SYSTEM[attr]] = item
    raw = {**(data.get("fields") or {}), **(data.get("tau_data") or {})}
    if data.get("user_data"):
        if "user_paths" in data:
            for path, names in data["user_paths"].items():
                vals = []
                for key, index in names:
                    value = raw.get(key)
                    if isinstance(value, list):
                        if 0 <= index < len(value):
                            vals.append(value[index])
                    elif index == 0:
                        vals.append(value)
                if vals:
                    result["Event.UserData." + path] = vals[0] if len(vals) == 1 else vals
        else:
            # Older scans stored only the final XML node name.
            for k, v in raw.items():
                result["Event.UserData.EventXML." + k] = v
    else:
        for k, v in raw.items():
            result["Event.EventData." + k] = v
            if "user_data" not in data:
                result["Event.UserData.EventXML." + k] = v
    return result


def _reader(path: str, evtx: bool) -> Read:
    suffix = re.fullmatch(r"(.+)\[([0-9]+)\]", path)
    index = int(suffix[2]) if suffix else None
    path = suffix[1] if suffix else path
    if not path or any(c in path for c in "()[]"):
        raise Unsupported("invalid Tau field path")
    if evtx and path == "Event.EventData.Data.#text":
        path = "Event.EventData.Data"
    name = field_name(path) if evtx else path
    parts = [name] if evtx else name.split(".")

    def read(e: Event) -> Any:
        value: Any = e
        for part in parts:
            if not isinstance(value, dict) or part not in value:
                return _MISSING
            value = value[part]
        if index is None:
            return value
        if isinstance(value, list) and index < len(value):
            return value[index]
        # The EVTX parser flattens a single unnamed Data element.
        if evtx and name == "Event.EventData.Data" and index == 0 and not isinstance(value, list):
            return value
        return _MISSING

    return read


def _cast(kind: str, value: Any) -> Any:
    if value is _MISSING:
        return _MISSING
    if value is None or isinstance(value, (dict, list)):
        return _INVALID
    if kind == "str":
        return _tau_string(value)
    try:
        if kind == "int":
            if isinstance(value, str) and not re.fullmatch(r"[+-]?[0-9]+", value):
                return _INVALID
            if isinstance(value, float):
                if not math.isfinite(value):
                    return _INVALID
                # Tau uses Rust's round() as i64: ties away from zero, then saturation.
                fraction, whole = math.modf(value)
                number = int(whole) + (fraction >= 0.5) - (fraction <= -0.5)
                return max(-(2**63), min(number, 2**63 - 1))
            number = int(value)
            return number if -(2**63) <= number < 2**63 else _INVALID
        if isinstance(value, str) and ("_" in value or not value.isascii() or value != value.strip()):
            return _INVALID
        real = float(value)
        return real if math.isfinite(real) else _INVALID
    except (ValueError, TypeError, OverflowError):
        return _INVALID


def _comparison(m: re.Match[str], evtx: bool) -> Test:
    kind, lhs, op, other, rhs, literal = m.groups()
    if (other and kind != other) or (kind == "str" and (not other or op != "==")):
        raise Unsupported("incompatible Tau operands")
    left = _reader(lhs, evtx)
    right = _reader(rhs, evtx) if other else None
    expected = _cast(kind, literal)
    if not other and (expected is _INVALID or (kind == "flt") != ("." in literal)):
        raise Unsupported("invalid Tau literal")

    def test(event: Event) -> bool | None:
        x = _cast(kind, left(event))
        # Tau evaluates operands in order. Only absent fields propagate Missing.
        if x is _MISSING or x is _INVALID:
            return None if x is _MISSING else False
        y = _cast(kind, right(event)) if right else expected
        if y is _MISSING or y is _INVALID:
            return None if y is _MISSING else False
        return COMPARE[op](x, y)

    return test


def _combine(results: Iterable[bool | None], minimum: int | None) -> bool | None:
    """None as threshold means AND. Missing fields stay distinct from failed matches."""
    seen = False
    count = 0
    for result in results:
        if minimum is None:
            if result is not True:
                return result
        elif result is not None:
            seen = True
            if result:
                count += 1
                if count >= minimum:
                    return minimum > 0
    if minimum is None:
        return True
    return minimum == 0 if seen else None


def _quantifier(op: str, count: str | None) -> int | None:
    if (op == "of") != (count is not None):
        raise Unsupported("invalid Tau quantifier")
    if op == "all":
        return None
    return int(count) if count else 1


def _field(key: str, value: Any, evtx: bool, prefix: str) -> Test:
    modifier = _FIELD.fullmatch(key)
    op, name, count = modifier.groups() if modifier else ("", key, None)
    threshold = _quantifier(op, count)
    read = _reader(prefix + name, evtx)
    vals = value if isinstance(value, list) else [value]
    if not vals or (op in ("all", "of") and len({type(v) for v in vals}) != 1):
        raise Unsupported("empty or mixed Tau quantifier")
    if op == "int" and any(isinstance(v, float) for v in vals):
        raise Unsupported("float literal in Tau integer comparison")
    tests = [_value(int(v) if op == "int" and isinstance(v, bool) else v, op) for v in vals]

    def check(event: Event) -> bool | None:
        raw = read(event)
        if raw is _MISSING:
            return False if op == "not" else None
        items = raw if isinstance(raw, list) else [raw]
        if op in ("int", "flt", "str"):
            items = [x for v in items if (x := _cast(op, v)) is not _INVALID]
            if not items:
                return False
        result = _combine((any(test(item) for item in items) for test in tests), threshold)
        return result is False if op == "not" else result

    return check


def _nested(path: str, body: Any, evtx: bool) -> Test:
    # Validate flattened XML paths even if some records supply an object instead.
    flat = _group(body, True, path + ".") if evtx else None
    if evtx and path in ("Event", "Event.System", "Event.UserData", "Event.EventData"):
        assert flat is not None
        return flat
    read = _reader(path, evtx)
    child = _group(body, False)

    def test(event: Event) -> bool | None:
        obj = read(event)
        if obj is _MISSING:
            return flat(event) if flat else None
        if isinstance(obj, dict):
            return child(obj)
        if isinstance(obj, list):
            # Conditions in a mapping must hold on the same member of the array.
            return any(child(item) is True for item in obj if isinstance(item, dict))
        return False

    return test


def _parts(body: Any, evtx: bool, prefix: str = "") -> tuple[list[Test], int | None]:
    if isinstance(body, list) and body:
        return [_group(v, evtx, prefix) for v in body], 1
    if isinstance(body, dict) and body:
        tests = []
        for key, value in body.items():
            if isinstance(value, dict) or (isinstance(value, list) and value
                                          and all(isinstance(item, dict) for item in value)):
                if "(" in str(key):
                    raise Unsupported("nested Tau modifier")
                tests.append(_nested(prefix + str(key), value, evtx))
            else:
                tests.append(_field(str(key), value, evtx, prefix))
        return tests, None
    raise Unsupported("empty or unsupported Tau group")


def _group(body: Any, evtx: bool, prefix: str = "") -> Test:
    parts, threshold = _parts(body, evtx, prefix)
    return lambda e: _combine((f(e) for f in parts), threshold)


class _Expression:
    """Tau binds OR more tightly than AND. Parse expressions separately from Sigma."""

    def __init__(self, body: Event, evtx: bool):
        self.text = str(body["condition"]).strip()
        if len(self.text) > 16384:
            raise Unsupported("oversized Tau condition")
        self.evtx = evtx
        self.groups = {str(k): _parts(v, evtx) for k, v in body.items() if k != "condition"}
        self.pos = 0

    def take(self, pattern: str) -> re.Match[str] | None:
        m = re.compile(pattern).match(self.text, self.pos)
        if m:
            self.pos = m.end()
            while self.pos < len(self.text) and self.text[self.pos].isspace():
                self.pos += 1
        return m

    def atom(self) -> Test:
        if self.take(r"\("):
            term = self.expr()
            if not self.take(r"\)"):
                raise Unsupported("unclosed Tau group")
            return term
        if self.take(r"not\b"):
            inner = self.atom()
            return lambda e: inner(e) is False
        reverse = self.take(_REVERSED.pattern)
        if reverse:
            literal, op, kind, path = reverse.groups()
            if kind != ("flt" if "." in literal else "int"):
                raise Unsupported("incompatible Tau operands")
            inverse = {"==": "==", ">": "<", "<": ">", ">=": "<=", "<=": ">="}
            normalized = _COMPARE.fullmatch(f"{kind}({path}) {inverse[op]} {literal}")
            if not normalized:
                raise Unsupported("invalid reversed Tau comparison")
            return _comparison(normalized, self.evtx)
        comparison = self.take(_COMPARE.pattern)
        if comparison:
            return _comparison(comparison, self.evtx)
        quant = self.take(r"(all|of)\(\s*([\w.-]+)\s*(?:,\s*(\d+)\s*)?\)")
        ident = quant or self.take(r"[\w.-]+")
        if not ident:
            raise Unsupported("invalid Tau condition")
        name = ident[2] if quant else ident[0]
        if name not in self.groups:
            raise Unsupported(f"unknown Tau identifier: {name}")
        parts, threshold = self.groups[name]
        if quant:
            threshold = _quantifier(quant[1], quant[3])
        return lambda e: _combine((f(e) for f in parts), threshold)

    def disjunction(self) -> Test:
        terms = [self.atom()]
        while self.take(r"or\b|\|\|"):
            terms.append(self.atom())
        return terms[0] if len(terms) == 1 else lambda e: _combine((f(e) for f in terms), 1)

    def expr(self) -> Test:
        terms = [self.disjunction()]
        while self.take(r"and\b|&&"):
            terms.append(self.disjunction())
        return terms[0] if len(terms) == 1 else lambda e: _combine((f(e) for f in terms), None)


def compile_tau(body: Any, *, evtx: bool = False) -> Matcher:
    if isinstance(body, dict) and "condition" in body:
        parser = _Expression(body, evtx)
        test = parser.expr()
        if parser.pos != len(parser.text):
            raise Unsupported("trailing Tau condition")
    else:
        test = _group(body, evtx)
    return lambda e: test(e) is True


def compile_filter(doc: Event) -> Matcher:
    if doc.get("kind") != "evtx":
        raise Unsupported("expected an EVTX filter")
    return compile_tau(doc["filter"], evtx=True)


def required_event_ids(body: Any) -> set[str]:
    """Only index conditions that imply an exact EventID constraint in every alternative."""
    if isinstance(body, list):
        alternatives = [required_event_ids(item) for item in body]
        return {v for group in alternatives for v in group} if all(alternatives) else set()
    if not isinstance(body, dict):
        return set()
    if "condition" in body:
        expr = str(body["condition"]).strip()
        first = re.match(r"^([\w.-]+)(?:$|\s+and\s+)", expr)
        if first and first[1] not in ("condition", "not"):
            return required_event_ids(body.get(first[1]))
        if re.fullmatch(r"[\w.-]+(?:\s+or\s+[\w.-]+)+", expr):
            terms = re.split(r"\s+or\s+", expr)
            return required_event_ids([body.get(name) for name in terms])
        return set()
    ids = body.get("Event.System.EventID")
    values = ids if isinstance(ids, list) else [ids]
    return {str(v) for v in values} if all(str(v).isdecimal() for v in values) else set()


def _container(spec: Event, target: str) -> Read:
    source = spec.get("field")
    if not isinstance(source, str):
        raise Unsupported("missing container field")
    read = _reader(source, True)
    lookup = _reader(target, False)
    kind = spec.get("format")
    delimiter, separator = spec.get("delimiter"), spec.get("separator")
    if kind == "kv":
        if not (isinstance(delimiter, str) and delimiter and isinstance(separator, str) and separator):
            raise Unsupported("invalid key-value delimiters")
    elif kind != "json":
        raise Unsupported("unknown container format")

    def get(event: Event) -> Any:
        text = read(event)
        if not isinstance(text, str):
            return _MISSING
        if kind == "json":
            try:
                obj = json.loads(text)
            except (ValueError, RecursionError):
                return _MISSING
            value = lookup(obj) if isinstance(obj, dict) else _MISSING
            return value if isinstance(value, (str, int, bool)) else _MISSING
        for line in text.split(delimiter):
            key, found, value = line.partition(separator)
            if found and key.strip() == target:
                return value
        return _MISSING

    return get


def output_columns(spec: Any) -> list[tuple[str, Read]]:
    """Compile optional Chainsaw display fields independently of the filter."""
    columns: list[tuple[str, Read]] = []
    if not isinstance(spec, list):
        return columns
    for field in spec[:64]:
        if not isinstance(field, dict) or not isinstance(field.get("to"), str):
            continue
        try:
            container = field.get("container")
            if container is not None and not isinstance(container, dict):
                continue
            read = _container(container, field["to"]) if container is not None else _reader(field["to"], True)
        except Unsupported:
            continue
        columns.append((str(field.get("name") or field["to"])[:128], read))
    return columns


def display_values(columns: list[tuple[str, Read]], event: Event) -> Event:
    return {name: v for name, read in columns if (v := read(event)) is not _MISSING}
