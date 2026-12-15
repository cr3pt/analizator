# FILE: src/analizator/preview/pst.py
"""Outlook PST/OST preview (T-044h) through libpff, read in place from the evidence stream.

libpff gets a read-only file object over the Source (no copy, works for multi-GB files).
Folders and a message list are tables; one message per page with its body as plain text,
attachments only hashed, transport headers checked like any mail. Nothing is extracted or opened.
"""
import email
import hashlib
from collections.abc import Iterator
from typing import Any

from analizator.preview import blocks
from analizator.preview.blocks import MAX_ROWS, Block
from analizator.preview.html_text import html_to_text
from analizator.preview.mail_msg import RISKY, header_findings
from analizator.preview.plugin import NOLIST, Options, PreviewError, Source

NAME = "pst"
MAX_FOLDERS = 20_000
MAX_MESSAGES = 200_000
MAX_ATTACHMENT = 64 << 20
CONTENT = {ord("p"): "PST", ord("o"): "OST", ord("a"): "PAB"}
ENCRYPTION = {0: "none", 1: "compressible", 2: "high"}


class SourceFile:
    """Read-only file object for libyal over a preview Source."""

    def __init__(self, src: Source) -> None:
        self._src, self._pos = src, 0

    def read(self, size: int = -1) -> bytes:
        size = self._src.size - self._pos if size is None or size < 0 else size
        data = self._src.read(self._pos, max(0, min(size, self._src.size - self._pos)))
        self._pos += len(data)
        return data

    def seek(self, offset: int, whence: int = 0) -> int:
        base = (0, self._pos, self._src.size)[whence]
        self._pos = max(0, base + offset)
        return self._pos

    def tell(self) -> int:
        return self._pos

    def get_size(self) -> int:
        return self._src.size


def probe(head: bytes, name: str) -> int:
    return 95 if head.startswith(b"!BDN") else 0


def _walk(folder: Any, path: str, folders: list[list[Any]], messages: list[tuple[str, Any]]) -> None:
    if len(folders) >= MAX_FOLDERS:
        return
    count = folder.number_of_sub_messages
    folders.append([path or "/", count])
    for i in range(count):
        if len(messages) >= MAX_MESSAGES:
            break
        messages.append((path or "/", folder.get_sub_message(i)))
    for i in range(folder.number_of_sub_folders):
        sub = folder.get_sub_folder(i)
        _walk(sub, f"{path}/{sub.name or ''}", folders, messages)


def _get(item: Any, name: str) -> Any:
    try:
        return getattr(item, name, None)
    except (OSError, ValueError):
        return None


def _text(v: Any) -> str:
    if isinstance(v, bytes):
        return v.decode("utf-8", errors="replace")
    return "" if v is None else str(v)


def message_blocks(m: Any, title: str) -> list[Block]:
    props = [(k, _text(_get(m, k))) for k in ("subject", "sender_name", "conversation_topic", "client_submit_time",
                                              "delivery_time", "creation_time", "modification_time", "identifier")]
    body = _text(_get(m, "plain_text_body"))
    links: list[list[str]] = []
    if not body and _get(m, "html_body"):
        body, found_links, _, _ = html_to_text(_text(_get(m, "html_body")))
        links = [list(x) for x in found_links]
    if not body and (rtf := _get(m, "rtf_body")):
        from analizator.preview.rtf import to_text

        body, links = to_text(rtf if isinstance(rtf, bytes) else _text(rtf).encode("latin-1", errors="replace"))
    found: list[dict[str, str]] = []
    headers = _text(_get(m, "transport_headers"))
    if headers:
        found += header_findings(email.message_from_string(headers))
    attachments = []
    for i in range(min(_get(m, "number_of_attachments") or 0, 1000)):
        try:
            a = m.get_attachment(i)
            name = _text(_get(a, "long_filename"))
            size = a.size or 0
            data = a.read_buffer(min(size, MAX_ATTACHMENT)) if size else b""
        except (OSError, ValueError) as exc:
            attachments.append([f"<unreadable: {exc}>", 0, ""])
            continue
        attachments.append([name, size, hashlib.sha256(data).hexdigest() if size <= MAX_ATTACHMENT else "too big"])
        if name.lower().endswith(RISKY):
            found.append(blocks.finding("medium", "risky_attachment", f"attachment: {name}"))
    out: list[Block] = [blocks.properties(title, [(k, v) for k, v in props if v]), blocks.findings("Findings", found)]
    if attachments:
        out.append(blocks.table("Attachments (not extracted)", ["Name", "Size", "SHA-256"], attachments))
    out.append(blocks.text("Body (plain text)", body, "pst"))
    if links:
        out.append(blocks.table("Links and remote resources (not opened)", ["Kind", "URL"], links))
    if headers:
        out.append(blocks.text("Transport headers", headers, "pst"))
    return out


def render(src: Source, opts: Options) -> Iterator[Block]:
    try:
        import pypff
    except ImportError as exc:
        raise PreviewError("PST/OST preview needs libpff-python (reinstall analizator)") from exc
    pff = pypff.file()
    try:
        pff.open_file_object(SourceFile(src))
    except OSError as exc:
        raise PreviewError(f"libpff cannot open the file: {exc}") from exc
    try:
        folders: list[list[Any]] = []
        messages: list[tuple[str, Any]] = []
        _walk(pff.get_root_folder(), "", folders, messages)
        yield blocks.properties("Outlook data file", [
            ("type", CONTENT.get(pff.content_type, pff.content_type)), ("encryption", ENCRYPTION.get(pff.encryption_type, pff.encryption_type)),
            ("size", src.size), ("folders", len(folders)), ("messages", len(messages)),
            ("orphan items (recoverable)", pff.number_of_orphan_items)])
        if opts.query != NOLIST:
            yield blocks.table("Folders", ["Folder", "Messages"], folders)
            first = min(opts.offset, max(0, len(messages) - 1))
            rows = [[i + 1, f, _text(_get(m, "delivery_time") or _get(m, "client_submit_time")),
                     _text(_get(m, "sender_name")), _text(_get(m, "subject")), _get(m, "number_of_attachments") or 0]
                    for i, (f, m) in enumerate(messages[first:first + MAX_ROWS], first)]
            yield blocks.table("Messages", ["#", "Folder", "Date", "From", "Subject", "Attachments"], rows,
                               len(messages) > first + MAX_ROWS)
        if messages:
            index = min(opts.page, len(messages) - 1)
            yield blocks.nav(index, len(messages), "message")
            yield from message_blocks(messages[index][1], f"Message {index + 1}")
    finally:
        pff.close()
