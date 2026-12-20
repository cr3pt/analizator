"""Schema 5 helpers shared by EVTX predicates and private correlation projections."""
import math
import re
import sqlite3
from contextlib import closing
from decimal import Decimal
from fractions import Fraction
from functools import lru_cache
from typing import Any

STRICT = frozenset({"sigma_unicode_like", "sigma_casefold", "sigma_numeric_cmp", "sigma_exact_sum", "regexp"})


@lru_cache(maxsize=256)
def _tokens(pattern: str) -> tuple[str | None, ...]:
    # None consumes one original character, an empty string consumes any run.
    parts: list[str | None] = []
    literal: list[str] = []
    chars = iter(pattern)
    for c in chars:
        if c == "\\":
            literal.append(next(chars))
        elif c in "%_":
            if literal:
                parts.append("".join(literal).casefold())
                literal.clear()
            parts.append(None if c == "_" else "")
        else:
            literal.append(c)
    if literal:
        parts.append("".join(literal).casefold())
    return tuple(parts)


@lru_cache(maxsize=256)
def _real_text(value: float) -> str:
    # Let the linked SQLite version choose the precision and exponent format.
    with closing(sqlite3.connect(":memory:")) as db:
        return str(db.execute("SELECT CAST(? AS TEXT)", (value,)).fetchone()[0])


def sqlite_text(value: Any) -> str:
    if isinstance(value, float):
        return _real_text(value)
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="surrogateescape")
    return str(value)


def unicode_like(value: Any, pattern: Any) -> bool | None:
    if value is None or pattern is None:
        return None
    if isinstance(value, bytes) or not isinstance(pattern, str):
        return False
    if len(pattern) > 16384 or len(str(value)) > 1 << 20:
        raise ValueError("oversized Unicode comparison")
    try:
        parts = _tokens(pattern)
    except StopIteration:
        return False
    text = sqlite_text(value)
    folded = text.casefold()
    # Wildcards can only start and end at source character boundaries.
    edges = None
    if len(text) != len(folded):
        edges = {}
        offset = 0
        for char in text:
            edges[offset] = offset + len(char.casefold())
            offset = edges[offset]

    def advance(i: int) -> int:
        return edges[i] if edges is not None else i + 1

    i = j = 0
    resume = -1
    retry = 0
    while j < len(parts) or i < len(folded):
        if j < len(parts):
            token = parts[j]
            if token == "":
                j += 1
                resume, retry = j, i
                if j == len(parts):
                    return True
                continue
            if token is None:
                if i < len(folded):
                    i = advance(i)
                    j += 1
                    continue
            elif folded.startswith(token, i):
                end = i + len(token)
                if edges is None or end == len(folded) or end in edges:
                    i, j = end, j + 1
                    continue
        if resume < 0 or retry == len(folded):
            return False
        retry = advance(retry)
        i, j = retry, resume
    return True


def _number(raw: Any) -> int | float | None:
    if isinstance(raw, str):
        raw = raw.strip(" \t\r\n")
        if len(raw) > 16384:
            raise ValueError("oversized numeric input")
        if not re.fullmatch(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?", raw):
            return None
        if not any(c in raw for c in ".eE"):
            return int(Decimal(raw))
        number = float(raw)
        return number if math.isfinite(number) else None
    return raw if isinstance(raw, (int, float)) else None


def numeric_cmp(a: Any, b: Any) -> int | None:
    x, y = _number(a), _number(b)
    if x is None or y is None:
        return None
    return int(x > y) - int(x < y)


class ExactSum:
    """Keep integral and fractional contributions separate as rows leave a window."""
    def __init__(self) -> None:
        self.integer = self.size = self.real_count = 0
        self.real = Fraction()

    def _change(self, raw: Any, direction: int) -> None:
        n = _number(raw)
        if isinstance(n, int):
            self.integer += direction * n
        elif isinstance(n, float) and math.isfinite(n):
            self.real += Fraction(n) * direction
            self.real_count += direction
        else:
            return
        self.size += direction

    def step(self, raw: Any) -> None:
        self._change(raw, 1)

    def inverse(self, raw: Any) -> None:
        self._change(raw, -1)

    def value(self) -> int | str | float | None:
        if not self.size:
            return None
        if self.real_count:
            total = self.integer + self.real
            try:
                return float(total)
            except OverflowError:
                return math.inf if total > 0 else -math.inf
        if -(1 << 63) <= self.integer < 1 << 63:
            return self.integer
        return format(Decimal(self.integer), "f")

    finalize = value


def register(db: sqlite3.Connection) -> None:
    db.create_function("sigma_unicode_like", 2, unicode_like, deterministic=True)
    db.create_function("sigma_casefold", 1, lambda x: x.casefold() if isinstance(x, str) else x, deterministic=True)
    db.create_function("sigma_numeric_cmp", 2, numeric_cmp, deterministic=True)
    db.create_window_function("sigma_exact_sum", 1, ExactSum)
