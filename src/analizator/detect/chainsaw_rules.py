"""Chainsaw EVTX filter subset over normalized single events."""
import re
from collections.abc import Callable
from typing import Any

from analizator.detect.sigma_rule import Matcher, Unsupported, condition

SYSTEM = {"Provider": "Provider_Name", "Provider_attributes.Name": "Provider_Name",
          "Computer": "Computer", "EventRecordID": "EventRecordID", "EventID": "EventID",
          "Channel": "Channel"}


def field_name(key: str) -> str:
    if key.startswith("Event.System.") and key[13:] in SYSTEM:
        return SYSTEM[key[13:]]
    for prefix in ("Event.EventData.", "Event.UserData.EventXML."):
        if key.startswith(prefix) and re.fullmatch(r"[\w -]+", key[len(prefix):]):
            return key[len(prefix):]
    raise Unsupported(f"unmapped EVTX field: {key}")


def _value(value: Any) -> Callable[[Any], bool]:
    if type(value) is int:
        return lambda x: str(x) == str(value)
    if not isinstance(value, str):
        raise Unsupported("expected text or integer")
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
    if doc.get("kind") != "evtx" or "aggregate" in doc:
        raise Unsupported("only non-aggregate EVTX filters supported")
    body = doc["filter"]
    if isinstance(body, dict) and "condition" in body:
        groups = {str(k): _group(v) for k, v in body.items() if k != "condition"}
        return condition(str(body["condition"]), groups)
    return _group(body)
