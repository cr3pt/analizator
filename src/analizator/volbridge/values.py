# FILE: src/analizator/volbridge/values.py
# SPDX-License-Identifier: LicenseRef-VSL-1.0 (see LICENSE in this directory)
"""Volatility 3 TreeGrid cell -> JSON value (worker side, T-059e). Duck-typed on class names, so it
needs no Volatility import and is testable without it. Absent/unreadable/N/A cells become None;
datetimes become UTC ISO-8601 strings (and their ns go to the row's timestamp); bytes become hex."""
import datetime
from typing import Any

MAX_STR = 4096
MAX_BYTES = 1024
_ABSENT = {"BaseAbsentValue", "UnreadableValue", "UnparsableValue", "NotApplicableValue", "NotAvailableValue"}


def _names(v: Any) -> set[str]:
    return {c.__name__ for c in type(v).__mro__}


def to_ns(t: datetime.datetime) -> int | None:
    if t.tzinfo is None:
        t = t.replace(tzinfo=datetime.UTC)
    try:
        delta = t - datetime.datetime(1970, 1, 1, tzinfo=datetime.UTC)
    except (OverflowError, ValueError):
        return None
    return (delta.days * 86_400 + delta.seconds) * 1_000_000_000 + delta.microseconds * 1000


def convert(v: Any) -> Any:
    if v is None or type(v) in (bool, float):
        return v
    names = _names(v)
    if names & _ABSENT:
        return None
    if isinstance(v, bool):
        return bool(v)
    if isinstance(v, int):  # format_hints.Hex / Bin are int subclasses; Hex keeps its form (as vol prints it)
        return f"{int(v):#x}" if "Hex" in names else int(v)
    if isinstance(v, datetime.datetime):
        if v.tzinfo is None:
            v = v.replace(tzinfo=datetime.UTC)
        return v.astimezone(datetime.UTC).isoformat()
    if isinstance(v, (bytes, bytearray, memoryview)):  # HexBytes, MultiTypeData without a str form
        b = bytes(v)
        return b[:MAX_BYTES].hex() + ("..." if len(b) > MAX_BYTES else "")
    if isinstance(v, str):
        return v[:MAX_STR]
    if "Disassembly" in names:
        return str(getattr(v, "data", b"")[:MAX_BYTES].hex())
    return str(v)[:MAX_STR]


def first_time_ns(values: list[Any]) -> int | None:
    """ns of the first real datetime cell (pslist CreateTime, netscan Created, ...)."""
    for v in values:
        if isinstance(v, datetime.datetime) and not (_names(v) & _ABSENT):
            return to_ns(v)
    return None
