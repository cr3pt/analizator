# FILE: src/analizator/preview/validate.py
"""Parent side of a preview (T-044a): reassemble block parts from the worker and check every field.

Nothing from the worker is trusted: JSON is parsed with the IPC rules (no duplicate keys, no NaN),
each block must match schema v1 exactly, numbers are bounded, image pixels must have exactly
width*height*4 bytes, and every string is neutralised (control and bidi characters become
visible escapes) before it can reach a widget.
"""
import base64
import binascii
import json
from dataclasses import dataclass, field
from typing import Any

from analizator.contracts.types import Artifact
from analizator.ipc.frames import FrameError, _no_duplicates, _reject_constant
from analizator.preview import blocks as B

BIDI = frozenset("‪‫‬‭‮⁦⁧⁨⁩‎‏؜")
SCHEMA: dict[str, frozenset[str]] = {
    "plugin": frozenset({"type", "name", "choices"}),
    "error": frozenset({"type", "message"}),
    "text": frozenset({"type", "title", "text", "encoding", "truncated"}),
    "properties": frozenset({"type", "title", "items"}),
    "table": frozenset({"type", "title", "columns", "rows", "truncated"}),
    "findings": frozenset({"type", "title", "items"}),
    "image": frozenset({"type", "title", "width", "height", "rgba"}),
    "nav": frozenset({"type", "page", "pages", "label"}),
    "cursor": frozenset({"type", "offset", "count", "total", "more", "query", "table"}),
}
FINDING = frozenset({"severity", "kind", "detail", "location"})


class PreviewInvalid(ValueError):
    """The worker sent something outside schema v1: the whole preview is discarded."""


def _clean_line(s: str) -> str:
    if s.isprintable() and not BIDI.intersection(s):
        return s  # fast path (C speed) for ordinary lines
    return "".join(f"\\u{ord(c):04x}" if c in BIDI or not (c.isprintable() or c == "\t") else c
                   for c in s)


def clean(s: str, multiline: bool = False) -> str:
    """Control, format and bidi characters become visible \\uXXXX escapes (tabs kept)."""
    if not multiline:
        return _clean_line(s.replace("\t", "\\u0009"))
    return "\n".join(_clean_line(line) for line in s.replace("\r\n", "\n").split("\n"))


def _str(v: Any, limit: int, multiline: bool = False) -> str:
    if type(v) is not str or len(v) > limit:
        raise PreviewInvalid("bad string")
    return clean(v, multiline)


def _int(v: Any, lo: int, hi: int) -> int:
    if type(v) is not int or not lo <= v <= hi:
        raise PreviewInvalid("bad number")
    return v


def _cell(v: Any) -> str | int | float | bool | None:
    if v is None or type(v) in (int, bool, float):
        return v  # type: ignore[no-any-return]
    return _str(v, B.MAX_CELL)


def _list(v: Any, limit: int) -> list[Any]:
    if type(v) is not list or len(v) > limit:
        raise PreviewInvalid("bad list")
    return v


def _bool(v: Any) -> bool:
    if type(v) is not bool:
        raise PreviewInvalid("bad flag")
    return v


def check_block(b: Any) -> dict[str, Any]:
    if type(b) is not dict or b.get("type") not in SCHEMA or set(b) != SCHEMA[b["type"]]:
        raise PreviewInvalid("unknown block or fields")
    t = b["type"]
    if t == "plugin":
        return {"type": t, "name": _str(b["name"], 32),
                "choices": [_str(c, 32) for c in _list(b["choices"], 32)]}
    if t == "error":
        return {"type": t, "message": _str(b["message"], 1000)}
    if t == "nav":
        pages = _int(b["pages"], 1, 1 << 20)
        return {"type": t, "page": _int(b["page"], 0, pages - 1), "pages": pages, "label": _str(b["label"], 32)}
    if t == "cursor":
        return {"type": t, "offset": _int(b["offset"], 0, 1 << 48), "count": _int(b["count"], 0, B.MAX_ROWS),
                "total": _int(b["total"], -1, 1 << 48), "more": _bool(b["more"]),
                "query": _str(b["query"], 8000, multiline=True), "table": _str(b["table"], B.MAX_CELL)}
    out: dict[str, Any] = {"type": t, "title": _str(b["title"], 200)}
    if t == "text":
        out |= {"text": _str(b["text"], B.MAX_TEXT, multiline=True), "encoding": _str(b["encoding"], 32),
                "truncated": _bool(b["truncated"])}
    elif t == "properties":
        out["items"] = [_pair(p) for p in _list(b["items"], B.MAX_ITEMS)]
    elif t == "table":
        cols = [_str(c, B.MAX_CELL) for c in _list(b["columns"], B.MAX_COLS)]
        out |= {"columns": cols, "truncated": _bool(b["truncated"]),
                "rows": [[_cell(v) for v in _list(r, B.MAX_COLS)] for r in _list(b["rows"], B.MAX_ROWS)]}
    elif t == "findings":
        out["items"] = [_finding(f) for f in _list(b["items"], B.MAX_ITEMS)]
    else:
        out |= _image(b)
    return out


def _pair(p: Any) -> list[Any]:
    p = _list(p, 2)
    if len(p) != 2:
        raise PreviewInvalid("bad property")
    return [_str(p[0], B.MAX_CELL), _cell(p[1])]


def _finding(f: Any) -> dict[str, str]:
    if type(f) is not dict or set(f) != FINDING or f["severity"] not in B.SEVERITIES:
        raise PreviewInvalid("bad finding")
    return {"severity": f["severity"], "kind": _str(f["kind"], 128), "detail": _str(f["detail"], B.MAX_CELL),
            "location": _str(f["location"], 512)}


def _image(b: dict[str, Any]) -> dict[str, Any]:
    w, h = _int(b["width"], 1, B.MAX_SIDE), _int(b["height"], 1, B.MAX_SIDE)
    if w * h > B.MAX_PIXELS or type(b["rgba"]) is not str:
        raise PreviewInvalid("image too large")
    try:
        px = base64.b64decode(b["rgba"], validate=True)
    except (binascii.Error, ValueError) as exc:
        raise PreviewInvalid("bad pixels") from exc
    if len(px) != w * h * 4:
        raise PreviewInvalid("pixel count does not match the size")
    return {"width": w, "height": h, "rgba": px}


@dataclass
class Preview:
    plugin: str = ""
    choices: list[str] = field(default_factory=list)
    blocks: list[dict[str, Any]] = field(default_factory=list)


class Collector:
    """Feed worker artifacts (module preview, kind block_part) in order; then call result()."""

    def __init__(self) -> None:
        self._parts: list[list[bytes]] = []
        self._open = False
        self._total = 0

    def add(self, a: Artifact) -> None:
        d = a.data
        if a.module != "preview" or a.kind != "block_part" or set(d) != {"block", "seq", "last", "b64"}:
            raise PreviewInvalid("unexpected artifact")
        i, seq, last = _int(d["block"], 0, B.MAX_BLOCKS), _int(d["seq"], 0, 1 << 10), _bool(d["last"])
        if seq == 0:
            if self._open or i != len(self._parts):
                raise PreviewInvalid("parts out of order")
            self._parts.append([])
        elif not self._open or i != len(self._parts) - 1 or seq != len(self._parts[-1]):
            raise PreviewInvalid("parts out of order")
        try:
            piece = base64.b64decode(_str_raw(d["b64"]), validate=True)
        except (binascii.Error, ValueError) as exc:
            raise PreviewInvalid("bad part") from exc
        self._total += len(piece)
        if self._total > B.MAX_OUTPUT + (1 << 20):
            raise PreviewInvalid("preview too large")
        self._parts[-1].append(piece)
        self._open = not last

    def result(self) -> Preview:
        if self._open:
            raise PreviewInvalid("truncated block")
        out = Preview()
        for parts in self._parts:
            try:
                raw = json.loads(b"".join(parts).decode("utf-8"), parse_constant=_reject_constant,
                                 object_pairs_hook=_no_duplicates)
            except (UnicodeDecodeError, ValueError, RecursionError, FrameError) as exc:
                raise PreviewInvalid("bad block JSON") from exc
            block = check_block(raw)
            if block["type"] == "plugin":
                out.plugin, out.choices = block["name"], block["choices"]
            else:
                out.blocks.append(block)
        return out


def _str_raw(v: Any) -> str:
    if type(v) is not str or len(v) > 2 << 20:
        raise PreviewInvalid("bad part")
    return v
