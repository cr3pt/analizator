# FILE: src/analizator/preview/mbox.py
"""mbox read in place (T-055c): Thunderbird folders and mail spools are often many GB.

The file is scanned in chunks for "From " separator lines; only the message heads for the list
and the one message shown are read, so no size limit applies to the mailbox itself.
"""
import re
from collections.abc import Iterator

from analizator.preview import blocks
from analizator.preview.blocks import Block
from analizator.preview.mail_msg import header_text, message_blocks
from analizator.preview.plugin import NOLIST, Options, PreviewError, Source

SEPARATOR = re.compile(rb"\nFrom [^\n]{0,4000}\n")
CHUNK = 8 << 20
KEEP = 4096  # bytes kept between chunks: a separator line is never split
MAX_MESSAGES = 200_000
HEAD = 8192


def spans(src: Source) -> list[tuple[int, int]]:
    """(start, end) of each message body, after its "From " line."""
    lines: list[tuple[int, int]] = []  # (separator line start, body start)
    buf, base, off = b"\n", -1, 0  # the leading "\n" lets the first line match
    while off < src.size and len(lines) < MAX_MESSAGES:
        data = src.read(off, min(CHUNK, src.size - off))
        if not data:
            break
        off += len(data)
        buf += data
        final = off >= src.size
        cut = len(buf) if final else max(0, len(buf) - KEEP)
        for m in SEPARATOR.finditer(buf):
            if m.start() >= cut or len(lines) >= MAX_MESSAGES:
                break
            lines.append((base + m.start() + 1, base + m.end()))
            cut = max(cut, m.end())
        buf, base = buf[cut:], base + cut
    return [(body, lines[i + 1][0] if i + 1 < len(lines) else src.size) for i, (_, body) in enumerate(lines)]


def _row(src: Source, i: int, s: int, e: int) -> list[object]:
    head = src.read(s, min(e - s, HEAD)).split(b"\n\n", 1)[0]
    fields: dict[bytes, str] = {}
    for line in head.split(b"\n"):
        k, sep, v = line.partition(b":")
        if sep and k.lower() in (b"from", b"subject", b"date") and k.lower() not in fields:
            fields[k.lower()] = header_text(v.strip().decode("latin-1"))
    return [i + 1, fields.get(b"date", ""), fields.get(b"from", ""), fields.get(b"subject", ""), e - s]


def render(src: Source, opts: Options) -> Iterator[Block]:
    found = spans(src)
    yield blocks.properties("Mailbox", [("format", "mbox"), ("messages", len(found)), ("size", src.size),
                                        ("truncated", len(found) >= MAX_MESSAGES)])
    if opts.query != NOLIST:
        first = min(opts.offset, max(0, len(found) - 1))
        rows = [_row(src, i, s, e) for i, (s, e) in enumerate(found[first:first + blocks.MAX_ROWS], first)]
        yield blocks.table("Messages", ["#", "Date", "From", "Subject", "Size"], rows,
                           len(found) > first + blocks.MAX_ROWS)
    if found:
        index = min(opts.page, len(found) - 1)
        yield blocks.nav(index, len(found), "message")
        s, e = found[index]
        if e - s > opts.max_bytes:
            raise PreviewError(f"message {index + 1} is {e - s} bytes, preview limit is {opts.max_bytes}")
        body = re.sub(rb"\n>(>*From )", rb"\n\1", src.read(s, e - s))  # undo mboxrd quoting
        yield from message_blocks(body, f"Message {index + 1}")
