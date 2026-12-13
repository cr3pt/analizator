# FILE: src/analizator/preview/text.py
"""Plain-text preview: encoding detection, line statistics, Trojan-Source and NUL findings."""
import codecs
from collections.abc import Iterator

from analizator.preview import blocks
from analizator.preview.blocks import Block
from analizator.preview.plugin import Options, Source

NAME = "text"
TEXT_LIMIT = 4 << 20  # bytes decoded for the view
BIDI = frozenset("‪‫‬‭‮⁦⁧⁨⁩‎‏؜")
BOMS = ((codecs.BOM_UTF32_LE, "utf-32"), (codecs.BOM_UTF32_BE, "utf-32"), (codecs.BOM_UTF8, "utf-8-sig"),
        (codecs.BOM_UTF16_LE, "utf-16"), (codecs.BOM_UTF16_BE, "utf-16"))
PL_CP1250 = frozenset(b"\xb9\xea\x9c\x9f\xbf\xb3\xf3\xe6\xf1\xa5\xca\x8c\x8f\xaf\xa3\xd3\xc6\xd1")
SUFFIXES = (".txt", ".log", ".csv", ".tsv", ".md", ".json", ".xml", ".plist", ".ini", ".conf", ".cfg",
            ".yaml", ".yml", ".sh", ".zsh", ".bash", ".py", ".js", ".html", ".htm", ".css", ".c",
            ".h", ".swift", ".m", ".strings", ".rtf", ".eml", ".srt", ".vtt", ".service", ".desktop")


def _utf16_guess(data: bytes) -> str | None:
    sample = data[:4096]
    if len(sample) < 8:
        return None
    even, odd = sample[0::2].count(0), sample[1::2].count(0)
    half = len(sample) // 2
    if odd > half * 0.6 and even < half * 0.1:
        return "utf-16-le"
    if even > half * 0.6 and odd < half * 0.1:
        return "utf-16-be"
    return None


def detect(data: bytes) -> tuple[str, bool]:
    """(codec, guessed). guessed = no BOM and not valid UTF-8."""
    for bom, codec in BOMS:
        if data.startswith(bom):
            return codec, False
    wide = _utf16_guess(data)
    if wide:
        return wide, True
    try:
        data.decode("utf-8")
        return "utf-8", False
    except UnicodeDecodeError as exc:
        if exc.start >= len(data) - 3 and exc.reason == "unexpected end of data":
            return "utf-8", False  # cut in the middle of a character by the size limit
    high = [b for b in data if b >= 0x80]
    polish = sum(b in PL_CP1250 for b in high)
    return ("cp1250" if high and polish * 2 >= len(high) else "cp1252"), True


def _binary_ratio(head: bytes) -> float:
    if not head:
        return 0.0
    ctrl = sum(1 for b in head if b < 32 and b not in (9, 10, 12, 13, 27))
    return ctrl / len(head)


def probe(head: bytes, name: str) -> int:
    if _utf16_guess(head) or any(head.startswith(b) for b, _ in BOMS):
        return 60
    ratio = _binary_ratio(head)
    if ratio > 0.01:
        return 0
    return 50 if name.lower().endswith(SUFFIXES) else 30


def render(src: Source, opts: Options) -> Iterator[Block]:
    data = src.read(0, min(src.size, TEXT_LIMIT, opts.max_bytes))
    codec, guessed = detect(data)
    body = data.decode(codec, errors="replace")
    lines = body.splitlines()
    crlf = body.count("\r\n")
    ends = "CRLF" if crlf and crlf >= body.count("\n") - crlf else ("LF" if "\n" in body else "-")
    props = [("encoding", codec + (" (guessed)" if guessed else "")), ("size", src.size),
             ("lines", len(lines)), ("line endings", ends),
             ("longest line", max((len(x) for x in lines), default=0))]
    found = []
    bidi = sum(1 for c in body if c in BIDI)
    if bidi:
        found.append(blocks.finding("medium", "bidi_control",
                                    f"{bidi} bidirectional control characters (text may display "
                                    "differently from what it contains; shown as escapes)"))
    nul = body.count("\x00")
    if nul and not codec.startswith("utf-16"):
        found.append(blocks.finding("low", "nul_bytes", f"{nul} NUL characters"))
    if body.count("�") > 0 and not guessed:
        found.append(blocks.finding("info", "undecodable", "some bytes are not valid in the encoding"))
    yield blocks.properties("Text", props)
    if found:
        yield blocks.findings("Findings", found)
    yield blocks.text("Text", body, codec, truncated=len(data) < src.size)
