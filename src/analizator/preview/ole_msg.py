# FILE: src/analizator/preview/ole_msg.py
"""Outlook .msg (OLE2 property streams) as mail preview blocks (T-044f)."""
import hashlib
from typing import Any

from analizator.preview import blocks
from analizator.preview.blocks import Block
from analizator.preview.html_text import html_to_text

PROPS = {"0037": "Subject", "0C1A": "Sender name", "0C1F": "Sender address", "0E04": "To", "0E03": "Cc",
         "0E02": "Bcc", "0042": "Sent representing", "1035": "Message-ID", "0070": "Topic"}


def _prop(ole: Any, base: list[str], tag: str) -> str | bytes | None:
    for suffix, kind in (("001F", "u"), ("001E", "a"), ("0102", "b")):
        path = [*base, f"__substg1.0_{tag}{suffix}"]
        if ole.exists(path):
            data = ole.openstream(path).read()[:4 << 20]
            if kind == "u":
                return data.decode("utf-16-le", errors="replace").rstrip("\0")
            return data.decode("cp1252", errors="replace").rstrip("\0") if kind == "a" else data
    return None


def msg_blocks(ole: Any) -> list[Block]:
    props = [(name, v) for tag, name in PROPS.items() if isinstance(v := _prop(ole, [], tag), str)]
    body = _prop(ole, [], "1000")
    html = _prop(ole, [], "1013")
    links: list[list[str]] = []
    if not isinstance(body, str) and html is not None:
        raw = html if isinstance(html, bytes) else html.encode()
        body, found_links, _, _ = html_to_text(raw.decode("utf-8", errors="replace"))
        links = [list(x) for x in found_links]
    if not isinstance(body, str) and isinstance(rtf := _prop(ole, [], "1009"), bytes):
        from analizator.preview.plugin import PreviewError
        from analizator.preview.rtf import to_text
        from analizator.preview.rtf_lzfu import decompress

        try:
            body, links = to_text(decompress(rtf))
        except PreviewError as exc:
            body = f"<compressed RTF body unreadable: {exc}>"
    attachments: list[list[Any]] = []
    for entry in ole.listdir(streams=False, storages=True):
        if len(entry) == 1 and entry[0].startswith("__attach_version1.0_"):
            name = _prop(ole, entry, "3707") or _prop(ole, entry, "3704") or ""
            data = _prop(ole, entry, "3701")
            data = data if isinstance(data, bytes) else b""
            attachments.append([name, len(data), hashlib.sha256(data).hexdigest()])
    out: list[Block] = [blocks.properties("Outlook message", props)]
    if attachments:
        out.append(blocks.table("Attachments (not extracted)", ["Name", "Size", "SHA-256"], attachments))
    out.append(blocks.text("Body (plain text)", body if isinstance(body, str) else "", "msg"))
    if links:
        out.append(blocks.table("Links and remote resources (not opened)", ["Kind", "URL"], links))
    headers = _prop(ole, [], "007D")
    if isinstance(headers, str) and headers:
        out.append(blocks.text("Transport headers", headers, "msg"))
    return out
