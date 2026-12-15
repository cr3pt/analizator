# FILE: src/analizator/preview/mail.py
"""Mail preview plugin (T-044g): single messages (.eml, Apple Mail .emlx) and mbox folders.

mbox: read in place by preview/mbox.py (T-055c); the list is a table and one message is shown per
page. emlx: the byte count line, the message, and Apple's plist trailer (flags, dates).
"""
import plistlib
import re
from collections.abc import Iterator
from typing import Any

from analizator.preview import blocks
from analizator.preview.blocks import Block
from analizator.preview.mail_msg import message_blocks
from analizator.preview.plugin import Options, Source, read_all

NAME = "mail"
HEADER_RE = re.compile(rb"^(Received|From|Return-Path|Delivered-To|MIME-Version|Message-ID|Date|Subject|To|"
                       rb"X-[\w-]+|DKIM-Signature|Authentication-Results|ARC-[\w-]+):", re.IGNORECASE)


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


def render(src: Source, opts: Options) -> Iterator[Block]:
    if src.read(0, 5) == b"From ":
        from analizator.preview.mbox import render as render_mbox

        yield from render_mbox(src, opts)
        return
    data = read_all(src, opts)
    if re.match(rb"\d{1,12}\s*\n", data):
        msg, props = _emlx(data)
        yield blocks.properties("Apple Mail", props)
        yield from message_blocks(msg)
    else:
        yield from message_blocks(data)
