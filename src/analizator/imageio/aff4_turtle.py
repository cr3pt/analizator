# FILE: src/analizator/imageio/aff4_turtle.py
"""The subset of RDF Turtle that AFF4 containers use (information.turtle), for T-067.

@prefix lines, IRIs <...>, prefixed names (aff4:size, the empty prefix ":"), "a" for rdf:type,
literals "..." with an optional ^^datatype or @lang, ';' and ',' lists, '.' ends a subject.
Result: {subject IRI: {predicate IRI: [object, ...]}}, an object being an IRI string or a
Literal(value, datatype). Input is untrusted: bounded size and token count; errors raise TurtleError."""
import re
from dataclasses import dataclass

RDF_TYPE = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"
MAX_TURTLE = 16 << 20
TOKEN = re.compile(r'''\s*(?:(\#[^\n]*)|(<[^<>"{}|^`\\\s]*>)|("""(?:[^"\\]|\\.|"(?!""))*"""|"(?:[^"\\\n]|\\.)*")|'''
                   r'''(\^\^)|(@[A-Za-z]+(?:-[A-Za-z0-9]+)*)|([;,.])|([A-Za-z_][\w.\-]*:[\w.\-%]*|:[\w.\-%]*)|'''
                   r'''([+-]?\d+(?:\.\d+)?)|(a)(?=[\s<"])|(\S))''')
ESCAPES = {"t": "\t", "n": "\n", "r": "\r", '"': '"', "'": "'", "\\": "\\"}


class TurtleError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class Literal:
    value: str
    datatype: str = ""


Graph = dict[str, dict[str, list[object]]]


def _unescape(s: str) -> str:
    return re.sub(r"\\(u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|.)",
                  lambda m: chr(int(m.group(1)[1:], 16)) if m.group(1)[0] in "uU" and len(m.group(1)) > 1
                  else ESCAPES.get(m.group(1), m.group(1)), s)


def _tokens(text: str) -> list[tuple[str, str]]:
    out, pos = [], 0
    while pos < len(text):
        m = TOKEN.match(text, pos)
        if m is None or m.end() == pos:
            if text[pos:].strip():
                raise TurtleError(f"bad Turtle near byte {pos}")
            break
        pos = m.end()
        kinds = ("comment", "iri", "str", "dt", "lang", "punct", "pname", "num", "a", "other")
        kind = next(k for k, g in zip(kinds, m.groups(), strict=True) if g is not None)
        if kind == "other":
            raise TurtleError(f"unexpected {m.group(10)!r} in Turtle")
        if kind != "comment":
            out.append((kind, m.group(kinds.index(kind) + 1)))
    return out


def parse(data: bytes) -> Graph:
    if len(data) > MAX_TURTLE:
        raise TurtleError("information.turtle too large")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise TurtleError("information.turtle is not UTF-8") from exc
    toks = _tokens(text)
    prefixes: dict[str, str] = {}
    graph: Graph = {}
    i = 0

    def term(k: str, v: str) -> str:
        if k == "iri":
            return v[1:-1]
        if k == "pname":
            pre, _, local = v.partition(":")
            if pre not in prefixes:
                raise TurtleError(f"unknown prefix {pre!r}")
            return prefixes[pre] + local
        if k == "a":
            return RDF_TYPE
        raise TurtleError(f"expected a name, got {v[:40]!r}")

    while i < len(toks):
        k, v = toks[i]
        if v == "@prefix":
            if i + 3 >= len(toks) or toks[i + 1][0] != "pname" or toks[i + 3][1] != ".":
                raise TurtleError("bad @prefix")
            prefixes[toks[i + 1][1][:-1]] = term(*toks[i + 2])
            i += 4
            continue
        subj = term(k, v)
        props = graph.setdefault(subj, {})
        i += 1
        while True:
            if i + 1 >= len(toks):
                raise TurtleError("truncated statement")
            pred = term(*toks[i])
            i += 1
            while True:
                ok, ov = toks[i]
                if ok == "str":
                    raw = ov[3:-3] if ov.startswith('"""') else ov[1:-1]
                    obj: object = Literal(_unescape(raw))
                    i += 1
                    if i < len(toks) and toks[i][0] == "dt":
                        obj = Literal(_unescape(raw), term(*toks[i + 1]))
                        i += 2
                    elif i < len(toks) and toks[i][0] == "lang":
                        i += 1
                elif ok == "num":
                    obj, i = Literal(ov, "number"), i + 1
                else:
                    obj, i = term(ok, ov), i + 1
                props.setdefault(pred, []).append(obj)
                if i >= len(toks) or toks[i][1] != ",":
                    break
                i += 1
            if i >= len(toks):
                raise TurtleError("truncated statement")
            sep = toks[i][1]
            i += 1
            if sep == ".":
                break
            if sep != ";":
                raise TurtleError("expected ';' or '.'")
            if i < len(toks) and toks[i][1] == ".":
                i += 1
                break
    return graph
