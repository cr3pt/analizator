"""Parse a bounded subset of Zircolite predicates. Rule SQL is never executed."""
import fnmatch
import ipaddress
import ntpath
import operator
import re
import sqlite3
from collections.abc import Callable
from contextlib import closing
from functools import lru_cache
from typing import Any

from analizator.detect.chainsaw_rules import number_test
from analizator.detect.sigma_rule import Unsupported
from analizator.detect.zircolite_strict import unicode_like

_ASCII = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
Predicate = Callable[[dict[str, Any]], bool | None]
_TOKEN = re.compile(r"""\s*('(?:''|[^'])*'|"[a-zA-Z_][\w.]*"|`[a-zA-Z_][\w.]*`|\|\||[a-zA-Z_]\w*|-?[0-9]+(?:\.[0-9]+)?|!=|<>|==|<=|>=|[=<>(),+/-])""")
_HEADER = re.compile(r"\s*SELECT\s+\*\s+FROM\s+logs\s+WHERE\s+", re.I)


_TIME_OPERATORS = {"=": operator.eq, "==": operator.eq, "!=": operator.ne, "<>": operator.ne,
                   ">": operator.gt, ">=": operator.ge, "<": operator.lt, "<=": operator.le}


def _identifier(name: str) -> str:
    """SQLite ignores ASCII case in column names, even for quoted identifiers."""
    return name.lower() if name.isascii() else name.translate(_ASCII)


class TimeParts:
    """Share one isolated clock per active scan. Standalone predicates close immediately."""

    def __init__(self) -> None:
        self.db: sqlite3.Connection | None = None
        self.required = False

    def close(self) -> None:
        if self.db is not None:
            self.db.close()
            self.db = None

    def read(self, fmt: str, value: Any) -> int | None:
        if not isinstance(value, str) or not re.match(r"[0-9]{4}-[0-9]{2}-[0-9]{2}(?:[ T]|$)", value):
            return None
        if self.db is None:
            with closing(sqlite3.connect(":memory:")) as db:
                return _time_part(db, fmt, value)
        return _time_part(self.db, fmt, value)


def _time_part(db: sqlite3.Connection, fmt: str, value: str) -> int | None:
    # Let SQLite handle offsets and rounding. Neither expression contains rule SQL.
    if fmt == "%j":
        return db.execute("SELECT 1 + (CAST(strftime('%j', ?, '-3 days', 'weekday 4') AS INTEGER) - 1) / 7",
                          (value,)).fetchone()[0]
    return db.execute("SELECT CAST(strftime(?, ?) AS INTEGER)", (fmt, value)).fetchone()[0]


CIDR_FUNCTION = "sigma_cidr_contains"


@lru_cache(maxsize=256)
def _network(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    return ipaddress.ip_network(value)


def cidr_contains(address: Any, network: Any) -> bool:
    if not isinstance(address, str) or not isinstance(network, str):
        return False
    try:
        net = _network(network) if len(network) <= 128 else ipaddress.ip_network(network)
        return ipaddress.ip_address(address) in net
    except ValueError:
        return False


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


def _glob(value: str) -> re.Pattern[str]:
    """Translate SQLite character classes before using fnmatch's bounded star matching."""
    parts = []
    pos = 0
    while pos < len(value):
        if value[pos] != "[":
            parts.append(value[pos])
            pos += 1
            continue
        pos += 1
        negate = value.startswith("^", pos)
        pos += int(negate)
        end = value.find("]", pos + int(value.startswith("]", pos)))
        if end < 0:
            raise Unsupported("unclosed GLOB class")
        chars = value[pos:end]
        if (not negate and chars.startswith("!")) or "-" in chars[1:-1] and not (
                len(chars) == 3 and chars[0] <= chars[2]):
            raise Unsupported("unsupported GLOB class")
        parts.append("[" + ("!" if negate else "") + chars + "]")
        pos = end + 1
    return re.compile(fnmatch.translate("".join(parts)))


class Parser:
    def __init__(self, query: str, clock: TimeParts | None = None, *, strict: bool = False):
        self.clock = clock or TimeParts()
        header = _HEADER.match(query)
        if not header:
            raise Unsupported("expected SELECT * FROM logs WHERE")
        if len(query) > 262144:
            raise Unsupported("predicate exceeds 256K characters")
        text = query.rstrip().removesuffix(";").rstrip()
        pos = header.end()
        self.tokens: list[str] = []
        while pos < len(text):
            m = _TOKEN.match(text, pos)
            if not m or len(self.tokens) >= 32768:
                raise Unsupported("unsupported or oversized predicate")
            self.tokens.append(m[1])
            pos = m.end()
        self.groups: dict[int, list[str]] = {}
        if len(query) > 16384 or len(self.tokens) > 2048:
            self._compact()
            if not self.groups or len(self.tokens) > 2048 or sum(map(len, self.tokens)) > 16384:
                raise Unsupported("oversized predicate after grouping")
        self.pos = 0
        self.constraints: dict[Predicate, set[str]] = {}
        self.event_ids: set[str] = set()
        self.columns: set[str] = set()
        self.functions: set[str] = set()
        self.strict = strict

    def _compact(self) -> None:
        """Only fold complete parenthesized disjunctions of literal substring tests."""
        tokens = self.tokens
        compact: list[str] = []
        i = 0
        while i < len(tokens):
            if tokens[i] == "(" and i + 5 < len(tokens):
                field = tokens[i + 1]
                start = i
                j = i + 1
                words = []
                while j + 3 < len(tokens) and tokens[j] == field and tokens[j + 1].upper() == "LIKE":
                    literal = tokens[j + 2]
                    if not (literal.startswith("'%") and literal.endswith("%'") and 4 < len(literal) <= 68):
                        break
                    word = literal[2:-2].replace("''", "'")
                    if any(c in word for c in ("%", "_", "\\", "\0")):
                        break
                    j += 3
                    if tokens[j].upper() == "ESCAPE":
                        if j + 2 >= len(tokens) or tokens[j + 1] != "'\\'":
                            break
                        j += 2
                    words.append(word)
                    if tokens[j] == ")" and len(words) >= 8:
                        self.groups[len(compact)] = words
                        compact.extend([field, "#group"])
                        i = j + 1
                        break
                    if tokens[j].upper() != "OR":
                        break
                    j += 1
                if i != start:
                    continue
            compact.append(tokens[i])
            i += 1
        self.tokens = compact

    def _contains_any(self, words: list[str]) -> Predicate:
        name = self.column()
        self.pos += 1  # synthetic operator, never accepted by the SQL lexer
        non_ascii = all(not word.isascii() for word in words)
        pattern = re.compile("|".join(map(re.escape, words)), re.ASCII | re.I)

        def match(event: dict[str, Any]) -> bool | None:
            value = event.get(name)
            if not isinstance(value, (str, int)):
                return None
            text = str(value)
            return not (non_ascii and text.isascii()) and pattern.search(text) is not None

        return match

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
        if re.fullmatch(r"-?[0-9]+(?:\.[0-9]+)?", value):
            return value
        raise Unsupported("expected a literal")

    def column(self) -> str:
        raw = self.pop()
        name = _identifier(raw.strip('"`'))
        if not all(part.isidentifier() for part in name.split(".")):
            raise Unsupported("invalid field")
        self.columns.add(name)
        return name

    def _escaped_reference(self) -> tuple[str, bool]:
        # pySigma escapes the right-hand field with exactly three nested REPLACE calls.
        # Compare the source values directly so % and _ in a filename stay literal.
        for _ in range(3):
            if not self.take("REPLACE") or not self.take("("):
                raise Unsupported("expected escaped field reference")
        other = self.column()
        for token in ("\\", "%", "_"):
            if not (self.take(",") and self.literal() == token and self.take(",")
                    and self.literal() == "\\" + token and self.take(")")):
                raise Unsupported("unsupported field escape")
        trailing = self.take("||")
        if trailing and self.literal() != "%":
            raise Unsupported("expected trailing wildcard")
        return other, trailing

    def reference_like(self, name: str, negate: bool, leading: bool) -> Predicate:
        other, trailing = self._escaped_reference()
        if not self.take("ESCAPE") or self.literal() != "\\":
            raise Unsupported("missing field escape")

        def compare(event: dict[str, Any]) -> bool | None:
            left, right = event.get(name), event.get(other)
            if left is None or right is None:
                return None
            a, b = str(left).translate(_ASCII), str(right).translate(_ASCII)
            if leading:
                return ((b in a) if trailing else a.endswith(b)) != negate
            return (a.startswith(b) if trailing else a == b) != negate

        return compare

    def _cidr(self) -> Predicate:
        if not self.take("("):
            raise Unsupported("expected CIDR arguments")
        name = self.column()
        if not self.take(","):
            raise Unsupported("expected literal network")
        network = self.literal()
        if not self.take(")"):
            raise Unsupported("invalid CIDR arguments")
        self.functions.add(CIDR_FUNCTION)
        return lambda event: cidr_contains(event.get(name), network)

    def _guarded_cidr(self) -> Predicate:
        if not self.take("WHEN"):
            raise Unsupported("expected CIDR guard")
        if self.take("INSTR"):
            if not self.take("("):
                raise Unsupported("invalid IPv6 guard")
            name = self.column()
            if not (self.take(",") and self.literal() == ":" and self.take(")")):
                raise Unsupported("invalid IPv6 separator")

            def guard(event: dict[str, Any]) -> bool:
                return ":" in str(event.get(name))
        else:
            guard = self.expr()
        if not (self.take("THEN") and self.take(CIDR_FUNCTION.upper())):
            raise Unsupported("expected CIDR test")
        check = self._cidr()
        if not (self.take("ELSE") and self.take("0") and self.take("END")):
            raise Unsupported("expected CIDR fallback")
        return lambda event: guard(event) is True and check(event) is True

    def _expect(self, *tokens: str) -> None:
        for token in tokens:
            if not self.take(token):
                raise Unsupported("unexpected SQL expression")

    def _time_test(self, iso: bool) -> Predicate:
        if iso:
            self._expect("(", "1", "+", "(", "CAST")
        self._expect("(", "STRFTIME", "(")
        fmt = self.literal()
        if fmt not in (("%j",) if iso else ("%M", "%H", "%d", "%W", "%m", "%Y")):
            raise Unsupported("unsupported timestamp part")
        self._expect(",")
        name = self.column()
        if iso:
            self._expect(",", "'-3 DAYS'", ",", "'WEEKDAY 4'")
        self._expect(")", "AS", "INTEGER", ")")
        if iso:
            self._expect("-", "1", ")", "/", "7", ")")
        compare = _TIME_OPERATORS.get(self.pop())
        raw = self.pop()
        if compare is None or not re.fullmatch(r"-?[0-9]{1,9}", raw):
            raise Unsupported("expected integer timestamp comparison")
        expected = int(raw)
        clock = self.clock
        clock.required = True

        def match(event: dict[str, Any]) -> bool | None:
            value = clock.read(fmt, event.get(name))
            return None if value is None else compare(value, expected)

        return match

    def _unicode_case(self) -> Predicate:
        self._expect("WHEN", "TYPEOF", "(")
        name = self.column()
        self._expect(")", "=", "'TEXT'")
        other = None
        if self.take("AND"):
            self._expect("TYPEOF", "(")
            other = self.column()
            self._expect(")", "=", "'TEXT'")
        self._expect("THEN")
        if other is not None:
            self._expect("SIGMA_CASEFOLD", "(")
            left = self.column()
            self._expect(")", "=", "SIGMA_CASEFOLD", "(")
            if left != name or self.column() != other:
                raise Unsupported("mismatched casefold fields")
            self._expect(")")
            self.functions.add("sigma_casefold")

            def compare(event: dict[str, Any]) -> bool | None:
                a, b = event.get(name), event.get(other)
                if isinstance(a, str) and isinstance(b, str):
                    return a.casefold() == b.casefold()
                return fallback(event)
        else:
            self._expect("SIGMA_UNICODE_LIKE", "(")
            if self.column() != name:
                raise Unsupported("mismatched Unicode field")
            self._expect(",")
            reference = None
            leading = trailing = False
            pattern = ""
            if self.tokens[self.pos:self.pos + 2] == ["'%'", "||"]:
                self.pos += 2
                leading = True
            if leading or (self.pos < len(self.tokens) and self.tokens[self.pos].upper() == "REPLACE"):
                reference, trailing = self._escaped_reference()
            else:
                pattern = self.literal()
            self._expect(")")
            self.functions.add("sigma_unicode_like")

            def compare(event: dict[str, Any]) -> bool | None:
                value = event.get(name)
                if not isinstance(value, str):
                    return fallback(event)
                if reference is None:
                    return unicode_like(value, pattern)
                raw = event.get(reference)
                if raw is None:
                    return None
                escaped = re.sub(r"([%_\\])", r"\\\1", str(raw))
                return unicode_like(value, "%" * leading + escaped + "%" * trailing)
        self._expect("ELSE")
        fallback = self.expr()
        self._expect("END")
        return compare

    def atom(self) -> Predicate:
        if self.pos in self.groups:
            return self._contains_any(self.groups[self.pos])
        if self.tokens[self.pos:self.pos + 3] == ["(", "1", "+"]:
            return self._time_test(True)
        if self.take("CAST"):
            return self._time_test(False)
        if self.take("("):
            inner = self.expr()
            if not self.take(")"):
                raise Unsupported("unclosed predicate")
            return inner
        if self.take("NOT"):
            inner = self.atom()
            return lambda event: None if (value := inner(event)) is None else not value
        if self.take("SIGMA_UNICODE_LIKE"):
            self._expect("(")
            column = self.column()
            self._expect(",")
            pattern = self.literal()
            self._expect(")")
            self.functions.add("sigma_unicode_like")
            return lambda event: unicode_like(event.get(column), pattern)
        if self.take(CIDR_FUNCTION.upper()):
            return self._cidr()
        if self.take("CASE"):
            if self.pos + 1 < len(self.tokens) and self.tokens[self.pos + 1].upper() == "TYPEOF":
                return self._unicode_case()
            return self._guarded_cidr()
        if self.take("COALESCE"):
            if not self.take("("):
                raise Unsupported("expected COALESCE expression")
            operand = self.expr()
            if not self.take(","):
                raise Unsupported("expected COALESCE fallback")
            default = self.pop()
            if default not in ("0", "1") or not self.take(")"):
                raise Unsupported("expected boolean COALESCE fallback")
            return lambda event: default == "1" if (v := operand(event)) is None else v
        name = self.column()

        def collation() -> bool:
            if self.take("NOCASE"):
                return True
            if self.take("BINARY"):
                return False
            raise Unsupported("unknown collation")

        nocase = collation() if self.take("COLLATE") else True
        if self.take("IS"):
            neg = self.take("NOT")
            if self.take("NULL"):
                return lambda event: (event.get(name) is None) != neg
            host = self.literal()
            if str(ipaddress.IPv4Address(host)) != host:
                raise Unsupported("expected IPv4 host")
            return lambda event: (event.get(name) == host) != neg
        negated = self.take("NOT")
        op = self.pop().upper()
        if negated and op not in ("LIKE", "GLOB", "IN", "REGEXP", "BETWEEN"):
            raise Unsupported("invalid NOT operator")
        ids: set[str] = set()
        if op == "LIKE":
            if self.pos < len(self.tokens) and self.tokens[self.pos].upper() == "REPLACE":
                return self.reference_like(name, negated, False)
            pattern = self.literal()
            if self.take("||"):
                if pattern != "%":
                    raise Unsupported("expected leading wildcard")
                return self.reference_like(name, negated, True)
            escaped = self.take("ESCAPE")
            esc = self.literal() if escaped else ""
            if escaped and len(esc) != 1:
                raise Unsupported("invalid escape")
            rx = _like(pattern, esc)

            def compare(x: str) -> bool:
                return rx.fullmatch(x) is not None
        elif op == "GLOB":
            rx = _glob(self.literal().partition("\0")[0])

            def compare(x: str) -> bool:
                return rx.fullmatch(x.partition("\0")[0]) is not None
        elif op == "REGEXP":
            if self.strict:
                self.functions.add("regexp")
            rx = re.compile(self.literal())

            def compare(x: str) -> bool:
                return rx.search(x) is not None
        elif (op == "BETWEEN" and self.pos < len(self.tokens)
              and re.fullmatch("'[0-9a-fA-F]{1,4}:'", self.tokens[self.pos])):
            start = self.literal()
            if not self.take("AND") or self.literal() != start[:-1] + ";":
                raise Unsupported("invalid IPv6 prefix range")
            prefix = start.translate(_ASCII) if nocase else start

            def compare(x: str) -> bool:
                return prefix <= (x.translate(_ASCII) if nocase else x) <= prefix[:-1] + ";"
        elif op in ("<", ">", "<=", ">=", "BETWEEN"):
            def bound(operator: str) -> Callable[[Any], bool]:
                value = self.literal()
                if not re.fullmatch(r"-?[0-9]+(?:\.[0-9]+)?", value):
                    raise Unsupported("expected numeric bound")
                return number_test(operator, value)

            first = bound(">=" if op == "BETWEEN" else op)
            if op == "BETWEEN" and not self.take("AND"):
                raise Unsupported("missing BETWEEN upper bound")
            last = bound("<=") if op == "BETWEEN" else None

            def compare(x: str) -> bool:
                return first(x) and (last is None or last(x))
        elif op in ("=", "==", "!=", "<>", "IN"):
            if op == "IN":
                if not self.take("("):
                    raise Unsupported("expected IN list")
                values = {self.literal()}
                while self.take(","):
                    values.add(self.literal())
                if not self.take(")"):
                    raise Unsupported("invalid IN list")
            elif self.pos < len(self.tokens) and self.tokens[self.pos][0] not in "'-0123456789":
                other = self.column()
                if other in ("null", "true", "false"):
                    raise Unsupported("expected a column name")

                def fields(event: dict[str, Any]) -> bool | None:
                    left, right = event.get(name), event.get(other)
                    if left is None or right is None:
                        return None
                    a, b = str(left), str(right)
                    if nocase:
                        a, b = a.translate(_ASCII), b.translate(_ASCII)
                    return (a == b) != (op in ("!=", "<>"))

                return fields
            else:
                values = {self.literal()}
                if self.take("COLLATE"):
                    nocase = collation()
            if name == "eventid" and not negated and op in ("=", "==", "IN") and all(v.isdecimal() for v in values):
                ids = values
            if nocase:
                values = {v.translate(_ASCII) for v in values}

            def compare(x: str) -> bool:
                if nocase:
                    x = x.lower() if x.isascii() else x.translate(_ASCII)
                return (x in values) != (op in ("!=", "<>"))
        else:
            raise Unsupported(f"operator {op}")

        def predicate(event: dict[str, Any]) -> bool | None:
            value = event.get(name)
            if self.strict and op == "REGEXP" and value is None:
                return negated
            return (compare(str(value)) != negated) if isinstance(value, (str, int)) else None

        if ids:
            self.constraints[predicate] = ids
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
        if len(terms) == 1:
            return terms[0]
        required = [self.constraints[t] for t in terms if t in self.constraints]
        if required:
            self.constraints[both] = set.intersection(*required)
        return both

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
        if len(terms) == 1:
            return terms[0]
        if all(t in self.constraints for t in terms):
            self.constraints[either] = {v for t in terms for v in self.constraints[t]}
        return either

    def compile(self) -> Predicate:
        result = self.expr()
        if self.pos != len(self.tokens):
            raise Unsupported("trailing SQL or unsupported clause")
        self.event_ids = self.constraints.get(result, set())
        return result


class ColumnNames(dict[str, str]):
    """Per-stream SQLite identifiers. Never retain event values or skip uncached fields."""

    def __missing__(self, key: str) -> str:
        name = _identifier(key)
        if len(self) < 256 and len(key) <= 128:
            self[key] = name
        return name


def event_columns(fields: dict[str, Any], *, ecs: bool = True,
                  names: ColumnNames | None = None) -> dict[str, Any]:
    """Preserve explicit ECS keys and only supply aliases backed by the event."""
    if names is None:
        names = ColumnNames()
    result = {names[k]: v for k, v in fields.items()}
    result["eventid"] = fields.get("EventID")
    if not ecs:
        return result
    for key, source in (("process.parent.command_line", "parentcommandline"),
                        ("process.parent.pe.original_file_name", "parentoriginalfilename"),
                        ("process.pe.original_file_name", "originalfilename"),
                        ("process.command_line", "commandline")):
        if source in result:
            result.setdefault(key, result[source])
    for key, source in (("process.name", "image"), ("process.parent.name", "parentimage")):
        path = result.get(source)
        if isinstance(path, str) and path:
            result.setdefault(key, ntpath.basename(path))
    return result
