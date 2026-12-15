# FILE: src/analizator/artifacts/v8value.py
"""V8 ValueSerializer (+ Blink envelope) decoder for IndexedDB values (T-054b).

Only data tags are decoded (primitives, strings, objects, arrays, Date, Map/Set, ArrayBuffer as
length); host objects (Blob, File) and anything unknown stop the walk and the value falls back to
the strings found in it. Never evaluates anything. Sources: v8/src/objects/value-serializer.cc,
blink v8_script_value_serializer.cc (version tag 0xFF, trailer offset tag 0xFE).
"""
import re
import struct
from datetime import UTC, datetime
from typing import Any

MAX_DEPTH = 64
MAX_ITEMS = 100_000
_STR = re.compile(rb"[\x20-\x7e]{4,}")


class V8Error(ValueError):
    pass


class _R:
    def __init__(self, b: bytes, off: int = 0) -> None:
        self.b, self.off, self.items, self.refs = b, off, 0, []  # type: ignore[var-annotated]

    def byte(self) -> int:
        if self.off >= len(self.b):
            raise V8Error("truncated value")
        self.off += 1
        return self.b[self.off - 1]

    def take(self, n: int) -> bytes:
        if n < 0 or self.off + n > len(self.b):
            raise V8Error("value past the end")
        self.off += n
        return self.b[self.off - n:self.off]

    def varint(self) -> int:
        v = shift = 0
        while True:
            c = self.byte()
            v |= (c & 0x7F) << shift
            if c < 0x80:
                return v
            shift += 7
            if shift > 63:
                raise V8Error("varint too long")

    def zigzag(self) -> int:
        v = self.varint()
        return (v >> 1) ^ -(v & 1)

    def double(self) -> float:
        return struct.unpack("<d", self.take(8))[0]


def _props(r: _R, end: int, depth: int) -> dict[str, Any]:
    out: dict[str, Any] = {}
    while True:
        if r.off < len(r.b) and r.b[r.off] == end:
            r.off += 1
            r.varint()  # property count
            return out
        k = _value(r, depth + 1)
        out[str(k)] = _value(r, depth + 1)


def _array(r: _R, tag: int, depth: int) -> list[Any]:
    n = r.varint()
    if n > MAX_ITEMS:
        raise V8Error("array too long")
    out: list[Any] = []
    if tag == 0x41:  # 'A' dense
        out = [_value(r, depth + 1) for _ in range(n)]
        extra = _props(r, 0x24, depth)  # '$'
    else:  # 'a' sparse: key/value pairs
        extra = _props(r, 0x40, depth)  # '@'
    r.varint()  # length
    if extra:
        out.append(extra)
    return out


def _value(r: _R, depth: int = 0) -> Any:
    if depth > MAX_DEPTH:
        raise V8Error("nested too deep")
    r.items += 1
    if r.items > MAX_ITEMS:
        raise V8Error("too many items")
    tag = r.byte()
    while tag == 0:  # padding
        tag = r.byte()
    simple = {0x5F: None, 0x30: None, 0x54: True, 0x46: False}  # _ 0 T F
    if tag in simple:
        return simple[tag]
    if tag == 0x49:  # I
        return r.zigzag()
    if tag == 0x55:  # U
        return r.varint()
    if tag == 0x4E:  # N
        return r.double()
    if tag == 0x5A:  # Z bigint
        bits = r.varint()
        mag = int.from_bytes(r.take(bits // 2), "little")
        return -mag if bits & 1 else mag
    if tag in (0x22, 0x53):  # " one-byte, S utf-8
        raw = r.take(r.varint())
        return raw.decode("latin-1" if tag == 0x22 else "utf-8", "replace")
    if tag == 0x63:  # c two-byte
        return r.take(r.varint()).decode("utf-16-le", "replace")
    if tag == 0x44:  # D
        ms = r.double()
        try:
            return datetime.fromtimestamp(ms / 1000, UTC).isoformat()
        except (OverflowError, OSError, ValueError):
            return ms
    if tag == 0x6F:  # o
        obj: dict[str, Any] = {}
        r.refs.append(obj)
        obj.update(_props(r, 0x7B, depth))  # {
        return obj
    if tag in (0x41, 0x61):
        return _array(r, tag, depth)
    if tag in (0x3B, 0x27):  # ; Map, ' Set
        items: list[Any] = []
        while r.off < len(r.b) and r.b[r.off] not in (0x3A, 0x2C):
            items.append(_value(r, depth + 1))
        r.off += 1
        r.varint()
        return dict(zip(items[::2], items[1::2], strict=False)) if tag == 0x3B else items
    if tag == 0x42:  # B ArrayBuffer
        return {"array_buffer_bytes": len(r.take(r.varint()))}
    if tag == 0x5E:  # ^ back reference
        idx = r.varint()
        return {"ref": idx}
    if tag in (0x79, 0x78, 0x7A):  # y true obj, x false obj, z number obj
        return {0x79: True, 0x78: False}.get(tag) if tag != 0x7A else r.double()
    if tag == 0x73:  # s String object
        return _value(r, depth + 1)
    raise V8Error(f"unsupported tag {tag:#04x} at {r.off - 1}")


def _envelope(b: bytes) -> int:
    """Offset of the V8 payload after Blink's version/trailer tags and V8's version tag."""
    off = 0
    while off + 1 < len(b) and b[off] in (0xFF, 0xFE):
        if b[off] == 0xFE:
            off += 13  # trailer offset tag: uint64 offset + uint32 size
            continue
        off += 1
        while off < len(b) and b[off] & 0x80:
            off += 1
        off += 1
    return off


def decode(value: bytes) -> tuple[Any, list[str]]:
    """(decoded value or None, readable strings); strings are the fallback for unsupported values."""
    try:
        return _value(_R(value, _envelope(value))), []
    except (V8Error, RecursionError):
        pass
    strings = [m.decode("ascii") for m in _STR.findall(value)]
    utf16 = re.findall(rb"(?:[\x20-\x7e]\x00){4,}", value)
    strings += [s.decode("utf-16-le") for s in utf16]
    return None, strings[:200]
