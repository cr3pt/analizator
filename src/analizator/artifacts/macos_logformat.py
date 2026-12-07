# FILE: src/analizator/artifacts/macos_logformat.py
"""printf-style formatting of Unified Log messages (T-016d2), close to `log show` output.

Handles os_log annotations %{public}, %{private}, %{bool}, %{BOOL}, %{time_t}, %{uuid_t},
%{errno}, %{darwin.errno}; unknown annotations fall back to the plain conversion.
Arguments come from macos_firehose (precision items are not arguments: '*' consumes nothing).
"""
import re
import struct
import uuid
from datetime import UTC, datetime

from analizator.artifacts.macos_firehose import PRIVATE, Arg

MISSING = "<decode: missing data>"
MAX_MESSAGE = 64 << 10
_SPEC = re.compile(
    r"%(?:\{(?P<ann>[^}]*)\})?(?P<flags>[-+ #0']*)(?P<width>\d+|\*)?(?:\.(?P<prec>\d+|\*))?"
    r"(?P<len>hh|h|ll|l|j|z|t|q|L)?(?P<conv>[diouxXeEfFgGaAcsSpPC@%])")
_BITS = {"hh": 8, "h": 16, "": 32, "l": 64, "ll": 64, "q": 64, "j": 64, "z": 64, "t": 64}


def format_message(fmt: str, args: tuple[Arg, ...]) -> str:
    it = iter(args)

    def repl(m: re.Match[str]) -> str:
        if m["conv"] == "%":
            return "%"
        try:
            value = next(it)
        except StopIteration:
            return MISSING
        return _one(m, value)

    return _SPEC.sub(repl, fmt)[:MAX_MESSAGE]


def _one(m: re.Match[str], v: Arg) -> str:
    if v == PRIVATE:
        return PRIVATE
    if v is None:
        return "(null)"
    ann = {a.strip() for a in (m["ann"] or "").split(",")}
    conv = m["conv"]
    if isinstance(v, bytes):
        return _bytes(v, ann, m["prec"])
    if isinstance(v, str):
        return _prec(v, m["prec"]) if conv in "s@SC" or not v.lstrip("-").isdigit() else _num(int(v), m, ann)
    return _num(v, m, ann)


def _prec(s: str, prec: str | None) -> str:
    return s[:int(prec)] if prec and prec.isdigit() else s


def _bytes(v: bytes, ann: set[str], prec: str | None) -> str:
    if "uuid_t" in ann and len(v) == 16:
        return str(uuid.UUID(bytes=v)).upper()
    if prec and prec.isdigit():
        v = v[:int(prec)]
    return v.hex()


def _num(v: int, m: re.Match[str], ann: set[str]) -> str:
    conv, length = m["conv"], m["len"] or ""
    if "bool" in ann:
        return "true" if v else "false"
    if "BOOL" in ann:
        return "YES" if v else "NO"
    if "time_t" in ann:
        try:
            return datetime.fromtimestamp(v, UTC).strftime("%Y-%m-%d %H:%M:%S%z")
        except (OverflowError, OSError, ValueError):
            return str(v)
    bits = _BITS.get(length, 64)
    unsigned = v & ((1 << bits) - 1)
    if "errno" in ann or "darwin.errno" in ann:
        return f"[{v}]"
    match conv:
        case "d" | "i":
            return _pad(str(v), m)
        case "u":
            return _pad(str(unsigned), m)
        case "x" | "X" | "o":
            s = format(unsigned, conv)
            return _pad(("0x" if conv == "x" else "0X" if conv == "X" else "0") + s if "#" in (m["flags"] or "") else s, m)
        case "p":
            return f"0x{unsigned:x}"
        case "c" | "C":
            return chr(unsigned) if unsigned < 0x110000 else str(v)
        case "e" | "E" | "f" | "F" | "g" | "G" | "a" | "A":
            f = struct.unpack("<d", struct.pack("<Q", v & (1 << 64) - 1))[0]
            if conv in "aA":
                return f.hex() if conv == "a" else f.hex().upper()
            return ("%" + (m["flags"] or "") + (m["width"] or "") + (f".{m['prec']}" if m["prec"] and m["prec"].isdigit() else "") + conv) % f
    return str(v)


def _pad(s: str, m: re.Match[str]) -> str:
    w = m["width"]
    if not w or not w.isdigit():
        return s
    flags = m["flags"] or ""
    if "-" in flags:
        return s.ljust(int(w))
    return s.rjust(int(w), "0" if "0" in flags else " ")
