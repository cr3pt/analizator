# FILE: src/analizator/preview/mail_msg.py
"""One RFC 5322 message as preview blocks (T-044g): headers, route, body text, attachments.

Parsed with the stdlib email package (compat32: tolerant of broken mail). Attachments are only
hashed, never extracted or opened; HTML is converted to text, remote content is listed, not fetched.
"""
import datetime
import email
import email.errors
import email.header
import email.utils
import hashlib
import re
from email.message import Message
from typing import Any

from analizator.preview import blocks
from analizator.preview.blocks import Block
from analizator.preview.html_text import html_to_text

KEY_HEADERS = ("From", "Sender", "To", "Cc", "Bcc", "Reply-To", "Return-Path", "Date", "Subject", "Message-ID",
               "In-Reply-To", "X-Mailer", "User-Agent", "X-Originating-IP")
RISKY = (".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta", ".lnk",
         ".iso", ".img", ".vhd", ".vhdx", ".msi", ".ps1", ".jar", ".app", ".pkg", ".dmg", ".command", ".scpt",
         ".docm", ".xlsm", ".pptm", ".one", ".chm", ".svg", ".html", ".htm")
MAX_PARTS = 500
MAX_BODY = 1_000_000


def header_text(raw: Any) -> str:
    if raw is None:
        return ""
    try:
        return str(email.header.make_header(email.header.decode_header(str(raw))))
    except (ValueError, LookupError, UnicodeError, email.errors.HeaderParseError):
        return str(raw)


def payload_text(part: Message) -> str:
    data = part.get_payload(decode=True)
    if not isinstance(data, bytes):
        return ""
    charset = part.get_content_charset() or "utf-8"
    try:
        return data.decode(charset, errors="replace")
    except LookupError:
        return data.decode("latin-1")


def _domain(addr: str) -> str:
    return email.utils.parseaddr(addr)[1].rpartition("@")[2].lower()


def header_findings(msg: Message) -> list[dict[str, str]]:
    out = []
    frm, reply, ret = (header_text(msg.get(h)) for h in ("From", "Reply-To", "Return-Path"))
    if reply and _domain(reply) and _domain(reply) != _domain(frm):
        out.append(blocks.finding("low", "reply_to_mismatch", f"Reply-To domain differs from From: {reply}"))
    if ret and _domain(ret) and _domain(frm) and _domain(ret) != _domain(frm):
        out.append(blocks.finding("info", "return_path_mismatch", f"Return-Path domain differs from From: {ret}"))
    name, addr = email.utils.parseaddr(frm)
    shown = re.findall(r"[\w.+-]+@[\w-]+\.[\w.-]+", name)
    if shown and shown[0].lower() != addr.lower():
        out.append(blocks.finding("medium", "display_name_spoof", f"display name shows another address: {frm}"))
    for h in ("Authentication-Results", "ARC-Authentication-Results", "Received-SPF"):
        for v in msg.get_all(h, [])[:20]:
            bad = re.findall(r"\b(spf|dkim|dmarc)=(fail|softfail|permerror)", str(v), re.IGNORECASE)
            if bad or (h == "Received-SPF" and str(v).lower().startswith(("fail", "softfail"))):
                out.append(blocks.finding("medium", "auth_fail", f"{h}: {str(v)[:300]}"))
    return out


def walk(msg: Message) -> tuple[str, list[list[Any]], list[tuple[str, str]], list[dict[str, str]]]:
    plain: list[str] = []
    html: list[str] = []
    attachments: list[list[Any]] = []
    found: list[dict[str, str]] = []
    for i, part in enumerate(msg.walk()):
        if i >= MAX_PARTS:
            found.append(blocks.finding("low", "many_parts", f"more than {MAX_PARTS} MIME parts; rest skipped"))
            break
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        name = header_text(part.get_filename() or "")
        disp = (part.get("Content-Disposition") or "").split(";")[0].strip().lower()
        if name or disp == "attachment" or not ctype.startswith("text/"):
            data = part.get_payload(decode=True)
            data = data if isinstance(data, bytes) else b""
            attachments.append([name, ctype, len(data), hashlib.sha256(data).hexdigest(), disp or "inline"])
            low = name.lower()
            if low.endswith(RISKY):
                double = re.search(r"\.(pdf|doc|docx|xls|xlsx|jpg|png|txt)\.\w+$", low)
                found.append(blocks.finding("high" if double else "medium", "risky_attachment",
                                            f"attachment type often used by malware: {name}"))
        elif ctype == "text/html":
            html.append(payload_text(part))
        else:
            plain.append(payload_text(part))
    links: list[tuple[str, str]] = []
    if html:
        text, links, scripts, forms = html_to_text("\n".join(html))
        remote = sum(1 for kind, url in links if kind != "link" and url.lower().startswith(("http:", "https:", "//")))
        if remote:
            found.append(blocks.finding("info", "remote_content", f"{remote} remote images/resources (not loaded)"))
        if scripts:
            found.append(blocks.finding("medium", "html_script", f"{scripts} scripts or event handlers in HTML"))
        if forms:
            found.append(blocks.finding("medium", "html_form", f"{forms} HTML forms (possible credential phishing)"))
        if not plain:
            plain.append(text)
    return "\n\n".join(plain)[:MAX_BODY], attachments, links, found


def message_blocks(raw: bytes, title: str = "Message") -> list[Block]:
    msg = email.message_from_bytes(raw)
    props = [(h, header_text(msg.get(h))) for h in KEY_HEADERS if msg.get(h) is not None]
    date = msg.get("Date")
    try:
        parsed = email.utils.parsedate_to_datetime(str(date)) if date else None
    except (ValueError, TypeError, IndexError):
        parsed = None
    if parsed is not None:
        props.append(("Date (UTC)", parsed.astimezone(datetime.UTC).isoformat()
                      if parsed.tzinfo else f"{parsed.isoformat()} (no zone)"))
    body, attachments, links, found = walk(msg)
    found = header_findings(msg) + found
    received = [[i + 1, " ".join(str(v).split())] for i, v in enumerate(msg.get_all("Received", [])[:200])]
    out: list[Block] = [blocks.properties(title, props), blocks.findings("Findings", found)]
    if attachments:
        out.append(blocks.table("Attachments (not extracted)", ["Name", "Type", "Size", "SHA-256", "Disposition"],
                                attachments))
    out.append(blocks.text("Body (plain text)", body, "mail"))
    if links:
        out.append(blocks.table("Links and remote resources (not opened)", ["Kind", "URL"],
                                [list(x) for x in links]))
    if received:
        out.append(blocks.table("Received chain (newest first)", ["Hop", "Received"], received))
    out.append(blocks.table("All headers", ["Name", "Value"], [[k, str(v)] for k, v in list(msg.items())[:2000]]))
    return out
