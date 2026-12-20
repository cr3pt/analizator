"""Chainsaw EVTX filter subset over normalized single events."""
import operator
import re
from collections.abc import Callable
from decimal import Decimal
from typing import Any

from analizator.detect.sigma_rule import Matcher, Unsupported, condition

SYSTEM = {"Provider": "Provider_Name", "Provider_attributes.Name": "Provider_Name",
          "Computer": "Computer", "EventRecordID": "EventRecordID", "EventID": "EventID",
          "Channel": "Channel", "Level": "Level", "Version": "Version",
          "Security_attributes.UserID": "SecurityUserID", "Execution_attributes.ProcessID": "ExecutionProcessID",
          "Execution_attributes.ThreadID": "ExecutionThreadID", "Keywords": "Keywords", "Task": "Task",
          "Opcode": "Opcode"}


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
    for prefix in ("Event.EventData.", "Event.UserData.EventXML."):
        if key.startswith(prefix) and re.fullmatch(r"[\w -]+", key[len(prefix):]):
            return key[len(prefix):]
    raise Unsupported(f"unmapped EVTX field: {key}")


def _value(value: Any) -> Callable[[Any], bool]:
    if value is None:
        return lambda x: x is None
    if isinstance(value, bool):
        return lambda x: x is value or str(x).lower() == str(value).lower()
    if type(value) is int:
        return lambda x: str(x) == str(value)
    if not isinstance(value, str):
        raise Unsupported("expected text or integer")
    numeric = re.fullmatch(r"(>=|<=|==|>|<|=)\s*([+-]?[0-9]+(?:\.[0-9]+)?)", value)
    if numeric:
        return number_test(numeric[1], numeric[2])
    if len(value) >= 2 and value[0] in ("'", '"') and value[0] == value[-1]:
        return lambda x: x is not None and str(x) == value[1:-1]
    folded = value.startswith("i")
    pattern = value[1:] if folded else value
    if pattern.startswith("?"):
        try:
            rx = re.compile(pattern[1:], re.I if folded else 0)
        except re.error as exc:
            raise Unsupported("invalid regex") from exc
        return lambda x: x is not None and rx.search(str(x)) is not None
    if pattern.startswith((">", "<", "=", "!", "'", '"')) or "*" in pattern[1:-1]:
        raise Unsupported("unsupported Tau matcher")
    left, right = pattern.startswith("*"), pattern.endswith("*")
    word = pattern.strip("*")
    if folded:
        word = word.casefold()

    def compare(x: Any) -> bool:
        if x is None:
            return False
        text = str(x).casefold() if folded else str(x)
        if left and right:
            return word in text
        if left:
            return text.endswith(word)
        if right:
            return text.startswith(word)
        return text == word

    return compare


def _field(key: str, values: Any) -> Matcher:
    name = field_name(key)
    tests = [_value(v) for v in (values if isinstance(values, list) else [values])]
    if not tests:
        raise Unsupported("empty list")

    def check(event: dict[str, Any]) -> bool:
        raw = event.get(name)
        return any(test(item) for item in (raw if isinstance(raw, list) else [raw]) for test in tests)

    return check


def _group(body: Any) -> Matcher:
    if isinstance(body, list) and body:
        alternatives = [_group(x) for x in body]
        return lambda event: any(test(event) for test in alternatives)
    if isinstance(body, dict) and body:
        checks = [_field(str(key), values) for key, values in body.items()]
        return lambda event: all(check(event) for check in checks)
    raise Unsupported("empty or unsupported Tau group")


def compile_filter(doc: dict[str, Any]) -> Matcher:
    if doc.get("kind") != "evtx":
        raise Unsupported("expected an EVTX filter")
    body = doc["filter"]
    if isinstance(body, dict) and "condition" in body:
        groups = {str(k): _group(v) for k, v in body.items() if k != "condition"}
        def sequence(m: re.Match[str]) -> str:
            key = m[2]
            if key not in groups or not isinstance(body[key], list):
                raise Unsupported("expected a Tau sequence")
            checks = [_group(part) for part in body[key]]
            minimum = len(checks) if m[1] == "all" else int(m[3] or 0)
            if not minimum or (m[1] == "all") == bool(m[3]):
                raise Unsupported("invalid Tau quantifier")
            label = f"__tau_{len(groups)}"
            if label in groups:
                raise Unsupported("reserved Tau identifier")
            groups[label] = lambda e: sum(test(e) for test in checks) >= minimum
            return label

        expr = re.sub(r"\b(all|of)\(\s*([\w.-]+)\s*(?:,\s*([0-9]+)\s*)?\)", sequence, str(body["condition"]))
        return condition(expr, groups)
    return _group(body)
