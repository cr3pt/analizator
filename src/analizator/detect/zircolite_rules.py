"""Parse a bounded subset of Zircolite predicates. No SQL is executed."""
import fnmatch
import re
from collections.abc import Callable
from typing import Any

from analizator.detect.sigma_rule import Unsupported

Predicate = Callable[[dict[str, Any]], bool | None]
_TOKEN = re.compile(r"""\s*('(?:''|[^'])*'|"[a-zA-Z_]\w*"|[a-zA-Z_]\w*|[0-9]+|!=|<>|==|[=(),])""")
_HEADER = re.compile(r"\s*SELECT\s+\*\s+FROM\s+logs\s+WHERE\s+", re.I)


def _like(value: str, escape: str) -> re.Pattern[str]:
    parts = []
    pos = 0
    while pos < len(value):
        c = value[pos]
        pos += 1
        if c == escape:
            if pos == len(value):
                raise Unsupported("incomplete LIKE escape")
            parts.append("[" + value[pos] + "]" if value[pos] in "*?[" else value[pos])
            pos += 1
        elif c == "%":
            parts.append("*")
        elif c == "_":
            parts.append("?")
        else:
            parts.append("[" + c + "]" if c in "*?[" else c)
    return re.compile(fnmatch.translate("".join(parts)), re.ASCII | re.I)


class Parser:
    def __init__(self, query: str):
        header = _HEADER.match(query)
        if not header or len(query) > 16384:
            raise Unsupported("expected SELECT * FROM logs WHERE")
        text = query.rstrip().removesuffix(";").rstrip()
        pos = header.end()
        self.tokens: list[str] = []
        while pos < len(text):
            m = _TOKEN.match(text, pos)
            if not m or len(self.tokens) >= 512:
                raise Unsupported("unsupported or oversized predicate")
            self.tokens.append(m[1])
            pos = m.end()
        self.pos = 0

    def take(self, word: str) -> bool:
        if self.pos < len(self.tokens) and self.tokens[self.pos].upper() == word:
            self.pos += 1
            return True
        return False

    def pop(self) -> str:
        if self.pos >= len(self.tokens):
            raise Unsupported("missing predicate token")
        self.pos += 1
        return self.tokens[self.pos - 1]

    def literal(self) -> str:
        value = self.pop()
        if value.startswith("'"):
            return value[1:-1].replace("''", "'")
        if value.isdecimal():
            return value
        raise Unsupported("expected a literal")

    def atom(self) -> Predicate:
        if self.take("("):
            inner = self.expr()
            if not self.take(")"):
                raise Unsupported("unclosed predicate")
            return inner
        if self.take("NOT"):
            inner = self.atom()
            return lambda event: None if (value := inner(event)) is None else not value
        name = self.pop().strip('"').lower()
        if not name.isidentifier():
            raise Unsupported("invalid field")
        if self.take("IS"):
            neg = self.take("NOT")
            if not self.take("NULL"):
                raise Unsupported("only IS NULL supported")
            return lambda event: (event.get(name) is None) != neg
        op = self.pop().upper()
        if op == "LIKE":
            pattern = self.literal()
            esc = self.literal() if self.take("ESCAPE") else ""
            if len(esc) > 1:
                raise Unsupported("invalid escape")
            rx = _like(pattern, esc)

            def compare(x: str) -> bool:
                return rx.fullmatch(x) is not None
        elif op in ("=", "==", "!=", "<>", "IN"):
            if op == "IN":
                if not self.take("("):
                    raise Unsupported("expected IN list")
                values = {self.literal()}
                while self.take(","):
                    values.add(self.literal())
                if not self.take(")"):
                    raise Unsupported("invalid IN list")
            else:
                values = {self.literal()}

            def compare(x: str) -> bool:
                return (x in values) != (op in ("!=", "<>"))
        else:
            raise Unsupported(f"operator {op}")

        def predicate(event: dict[str, Any]) -> bool | None:
            value = event.get(name)
            return compare(str(value)) if isinstance(value, (str, int)) else None

        return predicate

    def conjunction(self) -> Predicate:
        terms = [self.atom()]
        while self.take("AND"):
            terms.append(self.atom())

        def both(event: dict[str, Any]) -> bool | None:
            result: bool | None = True
            for term in terms:
                value = term(event)
                if value is False:
                    return False
                if value is None:
                    result = None
            return result
        return terms[0] if len(terms) == 1 else both

    def expr(self) -> Predicate:
        terms = [self.conjunction()]
        while self.take("OR"):
            terms.append(self.conjunction())

        def either(event: dict[str, Any]) -> bool | None:
            result: bool | None = False
            for term in terms:
                value = term(event)
                if value is True:
                    return True
                if value is None:
                    result = None
            return result
        return terms[0] if len(terms) == 1 else either

    def compile(self) -> Predicate:
        result = self.expr()
        if self.pos != len(self.tokens):
            raise Unsupported("trailing SQL or unsupported clause")
        return result
