# FILE: src/analizator/preview/ole_doc.py
"""Text of a Word 97-2003 .doc from its piece table (MS-DOC), plus field codes (T-044f)."""
import re
import struct
from typing import Any

from analizator.preview import blocks

MAX_CHARS = 2_000_000
FIELD_RE = re.compile(r"\x13([^\x13\x14\x15]*)[\x14\x15]")
DANGEROUS_FIELDS = re.compile(r"^\s*(DDEAUTO|DDE|INCLUDETEXT|INCLUDEPICTURE|IMPORT|LINK)\b", re.IGNORECASE)


class DocError(ValueError):
    pass


def _pieces(table: bytes, fc_clx: int, lcb: int) -> list[tuple[int, int, int, bool]]:
    """[(cp_start, cp_end, file offset, compressed)] from the Clx in the table stream."""
    clx = table[fc_clx:fc_clx + lcb]
    pos = 0
    while pos < len(clx) and clx[pos] == 0x01:  # Prc: skip property modifiers
        pos += 3 + struct.unpack("<H", clx[pos + 1:pos + 3])[0]
    if pos >= len(clx) or clx[pos] != 0x02:
        raise DocError("piece table not found")
    size = struct.unpack("<I", clx[pos + 1:pos + 5])[0]
    plc = clx[pos + 5:pos + 5 + size]
    n = (len(plc) - 4) // 12
    if n <= 0 or n > 100_000:
        raise DocError("bad piece count")
    cps = struct.unpack(f"<{n + 1}I", plc[:4 * (n + 1)])
    out = []
    for i in range(n):
        fc = struct.unpack("<I", plc[4 * (n + 1) + 8 * i + 2:4 * (n + 1) + 8 * i + 6])[0]
        compressed = bool(fc & 0x40000000)
        out.append((cps[i], cps[i + 1], (fc & 0x3FFFFFFF) // 2 if compressed else fc, compressed))
    return out


def doc_text(ole: Any) -> tuple[str, list[dict[str, str]]]:
    word = ole.openstream("WordDocument").read()
    if len(word) < 0x1AA or struct.unpack("<H", word[:2])[0] != 0xA5EC:
        raise DocError("not a Word binary document")
    flags = struct.unpack("<H", word[0x0A:0x0C])[0]
    if flags & 0x0100:
        return "", [blocks.finding("info", "encrypted", "document is encrypted or obfuscated; text not shown")]
    table_name = "1Table" if flags & 0x0200 else "0Table"
    if not ole.exists(table_name):
        raise DocError(f"{table_name} stream missing")
    table = ole.openstream(table_name).read()
    fc_clx, lcb_clx = struct.unpack("<II", word[0x1A2:0x1AA])
    parts: list[str] = []
    size = 0
    for cp0, cp1, fc, compressed in _pieces(table, fc_clx, lcb_clx):
        count = max(0, min(cp1 - cp0, MAX_CHARS - size))
        raw = word[fc:fc + count * (1 if compressed else 2)]
        parts.append(raw.decode("cp1252" if compressed else "utf-16-le", errors="replace"))
        size += count
        if size >= MAX_CHARS:
            break
    text = "".join(parts)
    found = []
    for m in FIELD_RE.finditer(text):
        instr = m.group(1).strip()
        if DANGEROUS_FIELDS.match(instr):
            sev = "high" if instr.upper().startswith("DDE") else "medium"
            found.append(blocks.finding(sev, "field_" + instr.split()[0].lower(),
                                        f"field code (not evaluated): {instr[:300]}", "WordDocument"))
    text = re.sub(r"\x13[^\x14\x15]*\x14?", "", text).replace("\x15", "")
    return text.replace("\r", "\n").replace("\x07", "\t").replace("\x0b", "\n").replace("\x0c", "\n"), found
