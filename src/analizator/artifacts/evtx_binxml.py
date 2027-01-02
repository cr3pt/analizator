# FILE: src/analizator/artifacts/evtx_binxml.py
"""Binary XML of Windows Event Logs (T-056a): tokens, templates, substitution values.

Python parser with optional Rust template and scalar decoding (libevtx-python has no wheels for the Python we ship). A record is a
template instance: the template (element tree with substitution slots) is parsed once per chunk
and cached, each record only decodes its substitution array. Everything is bounds-checked;
offsets are chunk-relative (the evidence is hostile). Layout per libyal's libevtx documentation.
"""
import struct
import sys
import uuid
from dataclasses import dataclass, field
from importlib import import_module
from typing import Any


def _load_native() -> Any:
    try:
        module = import_module("analizator_evtx")
    except (ImportError, OSError):
        return None
    if getattr(module, "API_VERSION", None) != 1:
        return None
    return module if all(callable(getattr(module, fn, None)) for fn in ("sid", "guid")) else None


# The bundled PyO3 module currently exposes tuple/vector helpers that are not
# safe on the local CPython 3.15 ABI (a NULL tuple item can terminate Python).
# Keep the fully bounded Python BinXML decoder active until that ABI is fixed;
# this does not change the on-disk parser or evidence boundaries.
_NATIVE = None if sys.version_info >= (3, 15) else _load_native()
MAX_DEPTH = 64
MAX_NODES = 20_000
FILETIME_EPOCH = 11_644_473_600


class HexValue(str):
    """Distinguish typed BinXML hexadecimal values from text with leading zeros."""


class GuidValue(str):
    """A typed BinXML GUID, preserving the original decoder's presentation."""


class BinXmlError(ValueError):
    pass


@dataclass(slots=True)
class Sub:
    index: int
    vtype: int
    optional: bool


@dataclass(slots=True)
class Node:
    name: str
    attrs: dict[str, Any] = field(default_factory=dict)
    children: list[Any] = field(default_factory=list)  # Node | Sub | str
    # A cached execution plan is not part of the decoded XML tree.
    plan: Any = field(default=None, init=False, compare=False, repr=False)


@dataclass(frozen=True, slots=True)
class FileTime:
    ns: int

    def __str__(self) -> str:
        render = getattr(_NATIVE, "format_filetime", None)
        if render is not None and type(self.ns) is int and 0 <= self.ns < (1 << 127):
            if (stamp := render(self.ns)) is not None:
                return stamp

        import datetime

        secs, ns = divmod(self.ns, 1_000_000_000)
        d = datetime.datetime.fromtimestamp(secs, datetime.UTC)
        return d.strftime("%Y-%m-%dT%H:%M:%S") + f".{ns:09d}Z"


def filetime(v: int) -> FileTime | None:
    return FileTime(v * 100 - FILETIME_EPOCH * 1_000_000_000) if v else None


def _sid(b: bytes) -> str:
    if len(b) < 8:
        return b.hex()
    rev, n = b[0], b[1]
    auth = int.from_bytes(b[2:8], "big")
    subs = struct.unpack_from(f"<{min(n, (len(b) - 8) // 4)}I", b, 8)
    return f"S-{rev}-{auth}" + "".join(f"-{s}" for s in subs)


_FIXED = {0x03: ("<b", 1), 0x04: ("<B", 1), 0x05: ("<h", 2), 0x06: ("<H", 2), 0x07: ("<i", 4), 0x08: ("<I", 4),
          0x09: ("<q", 8), 0x0A: ("<Q", 8), 0x0B: ("<f", 4), 0x0C: ("<d", 8), 0x14: ("<I", 4), 0x15: ("<Q", 8)}


def value(vtype: int, b: bytes) -> Any:
    """One substitution value (not BinXML, handled by the parser)."""
    if vtype & 0x80:
        base = vtype & 0x7F
        if base == 0x01:
            items = b.decode("utf-16-le", "replace").split("\0")
            return items[:-1] if items and items[-1] == "" else items
        size = {0x0F: 16, 0x11: 8, 0x12: 16}.get(base) or _FIXED.get(base, ("", 0))[1]
        return [value(base, b[i:i + size]) for i in range(0, len(b) - size + 1, size)] if size else b.hex()
    if vtype == 0x00:
        return None
    if vtype == 0x01:
        if _NATIVE is not None and type(b) is bytes and hasattr(_NATIVE, "utf16"):
            return _NATIVE.utf16(b)
        return b.decode("utf-16-le", "replace").rstrip("\0")
    if vtype == 0x02:
        return b.decode("latin-1").rstrip("\0")
    if vtype in _FIXED:
        fmt, size = _FIXED[vtype]
        if len(b) < size:
            raise BinXmlError("short value")
        v = struct.unpack_from(fmt, b)[0]
        return HexValue(f"0x{v:0{size * 2}x}") if vtype in (0x14, 0x15) else v
    if vtype == 0x0D:
        return bool(int.from_bytes(b[:4], "little")) if b else None
    if vtype == 0x0F:
        if len(b) < 16:
            return b.hex()
        if _NATIVE is not None and type(b) is bytes:
            return GuidValue(_NATIVE.guid(b))
        return GuidValue("{" + str(uuid.UUID(bytes_le=b[:16])).upper() + "}")
    if vtype == 0x10:
        return f"0x{int.from_bytes(b, 'little'):0{len(b) * 2}x}"
    if vtype == 0x11:
        return filetime(int.from_bytes(b[:8], "little")) if len(b) >= 8 else None
    if vtype == 0x12 and len(b) >= 16:
        y, mo, _, d, h, mi, s, ms = struct.unpack_from("<8H", b)
        return f"{y:04d}-{mo:02d}-{d:02d}T{h:02d}:{mi:02d}:{s:02d}.{ms:03d}Z"
    if vtype == 0x13:
        return _NATIVE.sid(b) if _NATIVE is not None and type(b) is bytes else _sid(b)
    return b.hex().upper()


class Parser:
    """BinXML of one chunk (bytes of the whole 64 KiB chunk; positions are chunk-relative)."""

    def __init__(self, chunk: bytes) -> None:
        self.c = chunk
        self.templates: dict[int, Node | None] = {}
        self.names: dict[int, str] = {}
        self.nodes = 0

    def _u(self, fmt: str, pos: int) -> tuple[Any, ...]:
        try:
            return struct.unpack_from(fmt, self.c, pos)
        except struct.error as exc:
            raise BinXmlError(f"out of bounds at {pos}") from exc

    def name(self, off: int) -> str:
        if off not in self.names:
            n, = self._u("<H", off + 6)
            raw = self.c[off + 8:off + 8 + 2 * n]
            if len(raw) != 2 * n:
                raise BinXmlError("name out of bounds")
            self.names[off] = raw.decode("utf-16-le", "replace")
        return self.names[off]

    def _name_at(self, pos: int) -> tuple[str, int]:
        """Name by offset; an inline name (offset == next position) is skipped over."""
        off, = self._u("<I", pos)
        pos += 4
        name = self.name(off)
        if off == pos:
            pos += 8 + 2 * len(name) + 2
        return name, pos

    def fragment(self, pos: int, end: int, depth: int = 0) -> tuple[list[Any], int]:
        """Top-level items (Node, Sub, or ('template', Node, values)) until EOF or end."""
        out: list[Any] = []
        stack: list[Node] = []
        while pos < end:
            tok = self.c[pos]
            t = tok & 0x0F
            if t == 0x00:  # EOF
                return out, pos + 1
            self.nodes += 1
            if self.nodes > MAX_NODES:
                raise BinXmlError("too many nodes")
            if t == 0x0F:
                pos += 4
            elif t == 0x01:  # open start element
                if len(stack) > MAX_DEPTH:
                    raise BinXmlError("too deep")
                _, _size = self._u("<HI", pos + 1)
                name, pos = self._name_at(pos + 7)
                node = Node(name)
                if tok & 0x40:
                    pos += 4  # attribute list size
                (stack[-1].children if stack else out).append(node)
                stack.append(node)
            elif t == 0x06:  # attribute
                if not stack:
                    raise BinXmlError("attribute outside an element")
                aname, pos = self._name_at(pos + 1)
                val, pos = self._attr_value(pos, depth)
                stack[-1].attrs[aname] = val
            elif t == 0x02:
                pos += 1
            elif t in (0x03, 0x04):  # close empty element / end element
                pos += 1
                if stack:
                    stack.pop()
            elif t == 0x05:  # value text
                text, pos = self._text(pos + 1)
                if stack:
                    stack[-1].children.append(text)
            elif t in (0x0D, 0x0E):
                idx, vt = self._u("<HB", pos + 1)
                (stack[-1].children if stack else out).append(Sub(idx, vt, t == 0x0E))
                pos += 4
            elif t == 0x0C:
                item, pos = self._template(pos, depth)
                (stack[-1].children if stack else out).append(item)
            elif t in (0x07, 0x08, 0x09):  # CDATA, char ref, entity ref: kept as text
                pos, text = self._misc(t, pos)
                if stack:
                    stack[-1].children.append(text)
            else:
                raise BinXmlError(f"unknown token {tok:#x} at {pos}")
        return out, pos

    def _text(self, pos: int) -> tuple[str, int]:
        vt, n = self._u("<BH", pos)
        raw = self.c[pos + 3:pos + 3 + 2 * n]
        if vt != 0x01 or len(raw) != 2 * n:
            raise BinXmlError("bad value text")
        return raw.decode("utf-16-le", "replace"), pos + 3 + 2 * n

    def _misc(self, t: int, pos: int) -> tuple[int, str]:
        if t == 0x07:
            n, = self._u("<H", pos + 1)
            return pos + 3 + 2 * n, self.c[pos + 3:pos + 3 + 2 * n].decode("utf-16-le", "replace")
        if t == 0x08:
            v, = self._u("<H", pos + 1)
            return pos + 3, chr(v)
        name, pos = self._name_at(pos + 1)
        return pos, {"amp": "&", "lt": "<", "gt": ">", "quot": '"', "apos": "'"}.get(name, f"&{name};")

    def _attr_value(self, pos: int, depth: int) -> tuple[Any, int]:
        tok = self.c[pos] if pos < len(self.c) else 0
        if tok & 0x0F == 0x05:
            return self._text(pos + 1)
        if tok in (0x0D, 0x0E):
            idx, vt = self._u("<HB", pos + 1)
            return Sub(idx, vt, tok == 0x0E), pos + 4
        if tok & 0x0F in (0x07, 0x08, 0x09):
            pos, text = self._misc(tok & 0x0F, pos)
            return text, pos
        return "", pos

    def _template(self, pos: int, depth: int) -> tuple[Any, int]:
        if depth > 8:
            raise BinXmlError("templates nested too deep")
        _, _tid, def_off = self._u("<BII", pos + 1)
        pos += 10
        if def_off == pos:  # definition inline: next offset, GUID, data size, fragment
            size, = self._u("<I", pos + 20)
            pos += 24 + size
        tpl = self._definition(def_off, depth)
        count, = self._u("<I", pos)
        pos += 4
        end = pos + 4 * min(count, 10_000)
        if end > len(self.c):
            raise BinXmlError("substitution descriptors out of bounds")
        typed = getattr(_NATIVE, "typed_substitutions", None)
        batch = typed or getattr(_NATIVE, "substitutions", None)
        if batch and count <= 10_000 and type(self.c) is bytes:
            result = batch(self.c, pos, count, (HexValue, GuidValue, FileTime)) if typed else batch(self.c, pos, count)
            if result is not None:
                decoded, pending, stop = result
                for index, start, length, kind in pending:
                    decoded[index] = self._substitution(start, length, kind, depth)
                return ("template", tpl, decoded), stop
        descs = struct.iter_unpack("<HBx", self.c[pos:end])
        pos += 4 * count
        values: list[Any] = []
        for size, vt in descs:
            values.append(self._substitution(pos, size, vt, depth))
            pos += size
        return ("template", tpl, values), pos

    def _substitution(self, pos: int, size: int, vt: int, depth: int) -> Any:
        raw = self.c[pos:pos + size]
        if len(raw) != size:
            raise BinXmlError("substitution value out of bounds")
        if vt == 0x21:
            return self.fragment(pos, pos + size, depth + 1)[0]
        try:
            return value(vt, raw)
        except (BinXmlError, struct.error, ValueError):
            return raw.hex()

    def _definition(self, off: int, depth: int) -> Node | None:
        if off not in self.templates:
            self.templates[off] = None  # guards against a template that includes itself
            size, = self._u("<I", off + 20)
            decode = getattr(_NATIVE, "template_ops", None)
            if decode and type(self.c) is bytes and self.nodes < MAX_NODES:
                result = decode(self.c, off + 24, off + 24 + size, MAX_NODES - self.nodes, MAX_DEPTH)
                if result is not None:
                    ops, count = result
                    nodes: list[Node] = []
                    for parent, kind, name, text, slot in ops:
                        if kind == 1:
                            node = Node(self.name(name))
                            nodes.append(node)
                            if parent:
                                nodes[parent - 1].children.append(node)
                        else:
                            value = Sub(*slot) if slot is not None else text
                            if kind == 6:
                                nodes[parent - 1].attrs[self.name(name)] = value
                            else:
                                nodes[parent - 1].children.append(value)
                    plan = getattr(_NATIVE, "TemplatePlan", None)
                    if plan is not None:
                        nodes[0].plan = plan([(parent, kind, self.name(name) if kind in (1, 6) else None, text, slot)
                                              for parent, kind, name, text, slot in ops])
                    self.nodes += count
                    self.templates[off] = nodes[0]
                    return nodes[0]
            items, _ = self.fragment(off + 24, off + 24 + size, depth + 1)
            self.templates[off] = next((i for i in items if isinstance(i, Node)), None)
        return self.templates[off]


def instantiate(item: Any, values: list[Any] | None = None) -> list[Any]:
    """Template instances with their values filled in: plain Nodes and text."""
    if isinstance(item, tuple) and item[0] == "template":
        _, tpl, vals = item
        if (plan := getattr(tpl, "plan", None)) is not None:
            render = getattr(plan, "render_fragments", None)
            rendered = render(vals, Node, instantiate) if render else plan.render(vals, Node)
            if rendered is not None:
                return rendered
        return [] if tpl is None else instantiate(tpl, vals)
    if isinstance(item, Sub):
        v = values[item.index] if values is not None and item.index < len(values) else None
        if isinstance(v, list) and v and all(isinstance(x, (Node, tuple)) for x in v):
            return [n for x in v for n in instantiate(x)]
        return [] if v is None or v == "" else [v]
    if isinstance(item, Node):
        attrs = {}
        for k, a in item.attrs.items():
            if isinstance(a, Sub):
                v = values[a.index] if values is not None and a.index < len(values) else None
                if v is None and a.optional:
                    continue
                attrs[k] = "" if v is None else v
            else:
                attrs[k] = a
        if len(item.children) == 1 and isinstance(sub := item.children[0], Sub) and values is not None:
            v = values[sub.index] if sub.index < len(values) else None
            if (v is None or v == "") and sub.optional:
                return []  # optional element without a value is left out (as libevtx does)
            if isinstance(v, list) and not any(isinstance(x, (Node, tuple)) for x in v):
                return [Node(item.name, dict(attrs), [x]) for x in v]  # array: one element per item
            if not isinstance(v, list):
                children = [] if v is None or v == "" else [v]
                return [Node(item.name, attrs, children)]
        children = [c for ch in item.children for c in instantiate(ch, values)]
        return [Node(item.name, attrs, children)]
    return [item]
