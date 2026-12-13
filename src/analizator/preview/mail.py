# FILE: src/analizator/preview/mail.py
"""Mail preview plugin (T-044g): single messages (.eml, Apple Mail .emlx) and mbox folders.

mbox: messages are split on "From " lines; the list is a table and one message is shown per
page. emlx: the byte count line, the message, and Apple's plist trailer (flags, dates).
"""
import plistlib
import re
from collections.abc import Iterator
from typing import Any

from analizator.preview import blocks
from analizator.preview.blocks import Block
from analizator.preview.mail_msg import header_text, message_blocks
from analizator.preview.plugin import Options, Source, read_all

NAME = "mail"
HEADER_RE = re.compile(rb"^(Received|From|Return-Path|Delivered-To|MIME-Version|Message-ID|Date|Subject|To|"
                       rb"X-[\w-]+|DKIM-Signature|Authentication-Results|ARC-[\w-]+):", re.IGNORECASE)
MBOX_SPLIT = re.compile(rb"(?:^|\n)From [^\n]*\n")
MAX_MESSAGES = 100_000


def probe(head: bytes, name: str) -> int:
    low = name.lower()
    if re.match(rb"\d{1,12}\s*\n", head) and HEADER_RE.match(head.split(b"\n", 1)[-1]):
        return 85  # emlx
    if head.startswith(b"From ") and b"\n" in head[:1000]:
        return 80 if HEADER_RE.search(head[:4096].split(b"\n", 1)[-1]) or low.endswith((".mbox", ".mbx")) else 30
    if HEADER_RE.match(head):
        return 75 if low.endswith((".eml", ".msg", ".txt")) or b"\nSubject:" in head[:65536] else 40
    return 0


def _emlx(data: bytes) -> tuple[bytes, list[tuple[str, Any]]]:
    first, _, rest = data.partition(b"\n")
    count = int(first.strip())
    msg, trailer = rest[:count], rest[count:]
    props: list[tuple[str, Any]] = [("format", "Apple Mail .emlx"), ("message bytes", count)]
    try:
        meta = plistlib.loads(trailer.strip()) if trailer.strip() else {}
    except (plistlib.InvalidFileException, ValueError, TypeError, OverflowError) as exc:
        meta = {"plist error": str(exc)}
    if isinstance(meta, dict):
        props += [(f"emlx {k}", v if isinstance(v, (str, int, float, bool)) else repr(v)[:500])
                  for k, v in list(meta.items())[:100]]
    return msg, props


def split_mbox(data: bytes) -> list[tuple[int, int]]:
    starts = [m.end() for _, m in zip(range(MAX_MESSAGES), MBOX_SPLIT.finditer(data), strict=False)]
    return [(s, (starts[i + 1] if i + 1 < len(starts) else len(data))) for i, s in enumerate(starts)]


def _mbox(data: bytes, page: int) -> Iterator[Block]:
    spans = split_mbox(data)
    rows = []
    for i, (s, e) in enumerate(spans[:blocks.MAX_ROWS]):
        head = data[s:min(e, s + 65536)].split(b"\n\n", 1)[0]
        fields = {}
        for line in head.split(b"\n"):
            k, sep, v = line.partition(b":")
            if sep and k.lower() in (b"from", b"subject", b"date") and k.lower() not in fields:
                fields[k.lower()] = header_text(v.strip().decode("latin-1"))
        rows.append([i + 1, fields.get(b"date", ""), fields.get(b"from", ""), fields.get(b"subject", ""), e - s])
    yield blocks.properties("Mailbox", [("format", "mbox"), ("messages", len(spans))])
    yield blocks.table("Messages", ["#", "Date", "From", "Subject", "Size"], rows, len(spans) > blocks.MAX_ROWS)
    if spans:
        index = min(page, len(spans) - 1)
        yield blocks.nav(index, len(spans), "message")
        s, e = spans[index]
        body = re.sub(rb"\n>(>*From )", rb"\n\1", data[s:e])  # undo mboxrd quoting
        yield from message_blocks(body, f"Message {index + 1}")


def render(src: Source, opts: Options) -> Iterator[Block]:
    data = read_all(src, opts)
    if re.match(rb"\d{1,12}\s*\n", data):
        msg, props = _emlx(data)
        yield blocks.properties("Apple Mail", props)
        yield from message_blocks(msg)
    elif data.startswith(b"From "):
        yield from _mbox(data, opts.page)
    else:
        yield from message_blocks(data)
