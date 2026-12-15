# FILE: src/analizator/preview/mysql_json.py
"""MySQL 8 binary JSON (T-061a, json_binary.cc layout) -> JSON text.

Objects and arrays come in a small (16-bit offsets) and a large (32-bit) form; scalars may be
inlined in the value entry. Opaque values (dates, decimals inside JSON) are shown like
mysqlbinlog: "base64:typeN:...". Depth and size are bounded; bad input = ValueError.
"""
import base64
import json
import struct
from typing import Any

MAX_DEPTH = 100
SMALL_OBJ, LARGE_OBJ, SMALL_ARR, LARGE_ARR, LITERAL = 0, 1, 2, 3, 4
INT16, UINT16, INT32, UINT32, INT64, UINT64, DOUBLE, STRING, OPAQUE = 5, 6, 7, 8, 9, 10, 11, 12, 15
FIXED = {INT16: "<h", UINT16: "<H", INT32: "<i", UINT32: "<I", INT64: "<q", UINT64: "<Q", DOUBLE: "<d"}


def _varlen(b: bytes, pos: int) -> tuple[int, int]:
    n = shift = 0
    for i in range(5):
        if pos + i >= len(b):
            break
        byte = b[pos + i]
        n |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return n, pos + i + 1
        shift += 7
    raise ValueError("bad variable length")


def _scalar(t: int, b: bytes, pos: int) -> Any:
    if t == LITERAL:
        return {0: None, 1: True, 2: False}[b[pos]]
    if t in FIXED:
        return struct.unpack_from(FIXED[t], b, pos)[0]
    if t == STRING:
        n, pos = _varlen(b, pos)
        if pos + n > len(b):
            raise ValueError("string outside the value")
        return b[pos:pos + n].decode("utf-8", "replace")
    if t == OPAQUE:
        ftype = b[pos]
        n, pos = _varlen(b, pos + 1)
        return f"base64:type{ftype}:" + base64.b64encode(b[pos:pos + n]).decode("ascii")
    raise ValueError(f"unknown JSON type {t}")


def _container(t: int, b: bytes, start: int, depth: int) -> Any:
    large = t in (LARGE_OBJ, LARGE_ARR)
    w = 4 if large else 2
    fmt = "<I" if large else "<H"
    count = struct.unpack_from(fmt, b, start)[0]
    is_obj = t in (SMALL_OBJ, LARGE_OBJ)
    keys_at = start + 2 * w
    values_at = keys_at + (count * (w + 2) if is_obj else 0)
    if count > len(b) or values_at + count * (1 + w) > len(b):
        raise ValueError("JSON container larger than the value")
    items = []
    for i in range(count):
        e = values_at + i * (1 + w)
        vt = b[e]
        inlined = vt in (LITERAL, INT16, UINT16) or (large and vt in (INT32, UINT32))
        val = (_scalar(vt, b, e + 1) if inlined
               else _value(vt, b, start + struct.unpack_from(fmt, b, e + 1)[0], depth + 1))
        items.append(val)
    if not is_obj:
        return items
    out = {}
    for i in range(count):
        k = keys_at + i * (w + 2)
        off, n = struct.unpack_from(fmt, b, k)[0], struct.unpack_from("<H", b, k + w)[0]
        out[b[start + off:start + off + n].decode("utf-8", "replace")] = items[i]
    return out


def _value(t: int, b: bytes, pos: int, depth: int) -> Any:
    if depth > MAX_DEPTH or pos >= len(b):
        raise ValueError("JSON nested too deep or offset outside the value")
    if t in (SMALL_OBJ, LARGE_OBJ, SMALL_ARR, LARGE_ARR):
        return _container(t, b, pos, depth)
    return _scalar(t, b, pos)


def to_text(b: bytes) -> str:
    if not b:
        return ""
    try:
        return json.dumps(_value(b[0], b, 1, 0), ensure_ascii=False)
    except (ValueError, KeyError, struct.error, IndexError, RecursionError):
        return "0x" + b.hex()
