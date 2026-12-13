# FILE: src/analizator/llm/sanitize.py
"""Evidence text -> prompt-safe text (SPEC §7.5).

Every string that came from evidence is treated as hostile: control and bidi/format characters
are made visible, angle brackets are escaped so no `<evidence>`/`</evidence>` (or any other
markup) can be forged inside a block, and length is capped.
"""
import unicodedata

ELLIPSIS = " [...cut]"


def _char(c: str) -> str:
    if c == "<":
        return "&lt;"
    if c == ">":
        return "&gt;"
    if c == "&":
        return "&amp;"
    if c in "\t ":
        return " "
    if c == "\n":
        return "\\n"
    # Cc control, Cf format (bidi overrides, zero-width), Cs surrogates, Co private use, Zl/Zp.
    if unicodedata.category(c) in ("Cc", "Cf", "Cs", "Co", "Zl", "Zp"):
        return f"\\u{ord(c):04x}"
    return c


def sanitize(text: str, limit: int) -> str:
    out: list[str] = []
    size = 0
    for c in text:
        piece = _char(c)
        if size + len(piece) > limit:
            out.append(ELLIPSIS)
            break
        out.append(piece)
        size += len(piece)
    return "".join(out)
