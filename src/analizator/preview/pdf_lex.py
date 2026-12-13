# FILE: src/analizator/preview/pdf_lex.py
"""Minimal, defensive PDF lexing for the structure analyzer (T-044c). Nothing is ever executed.

Works on raw bytes with regular expressions and bounded loops, so it tolerates broken xref
tables and hostile files (the analyzer must see what a lenient reader would act on).
"""
import base64
import binascii
import re
import zlib
from dataclasses import dataclass, field

MAX_OBJECTS = 200_000
MAX_STREAM_OUT = 16 << 20  # decoded bytes of one stream
MAX_TOTAL_OUT = 128 << 20  # decoded bytes of all streams of one file
OBJ_RE = re.compile(rb"(\d{1,10})\s+(\d{1,5})\s+obj\b")
NAME_RE = re.compile(rb"/([^\s/<>\[\]()%{}]*)")
DELIM = b"()<>[]{}/%"


@dataclass
class PdfObject:
    num: int
    gen: int
    offset: int
    body: bytes  # dictionary / value part, names normalised (#xx decoded)
    raw_stream: bytes | None = None
    obfuscated: bool = False
    in_objstm: bool = False
    stream: bytes | None = field(default=None, repr=False)  # decoded lazily
    stream_error: str = ""


def normalise_names(data: bytes) -> tuple[bytes, bool]:
    """Decode #xx escapes in names (/J#61vaScript -> /JavaScript); True if any were used."""
    used = False

    def fix(m: re.Match[bytes]) -> bytes:
        nonlocal used
        name = m.group(1)
        if b"#" not in name:
            return m.group(0)
        used = True

        def char(h: re.Match[bytes]) -> bytes:
            c = bytes([int(h.group(1), 16)])
            return c if c.isalnum() else h.group(0)  # a decoded delimiter would split the name

        return b"/" + re.sub(rb"#([0-9A-Fa-f]{2})", char, name)

    return NAME_RE.sub(fix, data), used


def literal_string(data: bytes, pos: int) -> tuple[bytes, int]:
    """data[pos] == '(' -> (decoded bytes, index after ')'). Unbalanced = until the end."""
    out, depth, i = bytearray(), 0, pos
    escapes = {ord("n"): 10, ord("r"): 13, ord("t"): 9, ord("b"): 8, ord("f"): 12}
    while i < len(data):
        c = data[i]
        if c == 0x5C and i + 1 < len(data):  # backslash
            n = data[i + 1]
            if n in escapes:
                out.append(escapes[n])
                i += 2
            elif 0x30 <= n <= 0x37:
                m = re.match(rb"[0-7]{1,3}", data[i + 1:i + 4])
                assert m is not None
                out.append(int(m.group(0), 8) & 0xFF)
                i += 1 + len(m.group(0))
            elif n in b"\r\n":
                i += 3 if data[i + 1:i + 3] == b"\r\n" else 2
            else:
                out.append(n)
                i += 2
            continue
        if c == 0x28:
            depth += 1
            if depth == 1:
                i += 1
                continue
        elif c == 0x29:
            depth -= 1
            if depth == 0:
                return bytes(out), i + 1
        out.append(c)
        i += 1
    return bytes(out), i


def hex_string(data: bytes, pos: int) -> tuple[bytes, int]:
    end = data.find(b">", pos)
    end = len(data) if end < 0 else end
    digits = re.sub(rb"[^0-9A-Fa-f]", b"", data[pos + 1:end])
    if len(digits) % 2:
        digits += b"0"
    return binascii.unhexlify(digits), end + 1


def text(b: bytes) -> str:
    if b.startswith(b"\xfe\xff"):
        return b[2:].decode("utf-16-be", errors="replace")
    if b.startswith(b"\xef\xbb\xbf"):
        return b[3:].decode("utf-8", errors="replace")
    return b.decode("latin-1")


def _value_at(body: bytes, pos: int) -> tuple[str, bytes | tuple[int, int]] | None:
    if body[pos:pos + 1] == b"(":
        return "str", literal_string(body, pos)[0]
    if body[pos:pos + 1] == b"<" and body[pos:pos + 2] != b"<<":
        return "str", hex_string(body, pos)[0]
    ref = re.match(rb"(\d{1,10})\s+(\d{1,5})\s+R", body[pos:pos + 40])
    if ref:
        return "ref", (int(ref.group(1)), int(ref.group(2)))
    name = re.match(rb"/([^\s/<>\[\]()%{}]*)", body[pos:pos + 256])
    return ("name", name.group(1)) if name else None


def value_after(body: bytes, key: bytes) -> tuple[str, bytes | tuple[int, int]] | None:
    """Value of /key: ("str", bytes) | ("ref", (num, gen)) | ("name", b".."); a string or
    reference wins over a name (/S /URI /URI (...) -> the string)."""
    first = None
    pattern = rb"/" + re.escape(key) + rb"(?![^\s/<>\[\]()%{}])\s*"
    for _, m in zip(range(64), re.finditer(pattern, body), strict=False):
        val = _value_at(body, m.end())
        if val is not None and val[0] != "name":
            return val
        first = first or val
    return first


def name_text(raw: bytes) -> str:
    return re.sub(rb"#([0-9A-Fa-f]{2})", lambda h: bytes([int(h.group(1), 16)]), raw).decode("latin-1")


def filters(body: bytes) -> list[bytes]:
    m = re.search(rb"/Filter\s*(\[[^\]]*\]|/[^\s/<>\[\]()%{}]+)", body)
    return [] if m is None else re.findall(rb"/([^\s/<>\[\]()%{}]+)", m.group(1))


def _a85(data: bytes) -> bytes:
    data = re.sub(rb"\s", b"", data)
    if data.startswith(b"<~"):
        data = data[2:]
    return base64.a85decode(data.split(b"~>")[0] + b"~>", adobe=True)


def decode_stream(raw: bytes, body: bytes, budget: list[int]) -> bytes:
    """Apply Flate/ASCIIHex/ASCII85 (and their short names); other filters leave bytes as they are."""
    data = raw
    for f in filters(body)[:8]:
        if f in (b"FlateDecode", b"Fl"):
            d = zlib.decompressobj()
            data = d.decompress(data, MAX_STREAM_OUT)
            if d.unconsumed_tail:
                raise ValueError("stream expands past the limit")
        elif f in (b"ASCIIHexDecode", b"AHx"):
            data = hex_string(b"<" + data, 0)[0]
        elif f in (b"ASCII85Decode", b"A85"):
            data = _a85(data)
        else:
            break  # images (DCT, JBIG2, ...) and LZW stay encoded
        budget[0] -= len(data)
        if budget[0] < 0:
            raise ValueError("total decoded stream size over the limit")
    return data
