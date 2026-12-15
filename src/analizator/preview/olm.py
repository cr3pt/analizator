# FILE: src/analizator/preview/olm.py
"""Outlook for Mac archive (.olm) preview (T-055d), read in place from the evidence stream.

An .olm is a ZIP: Accounts/<account>/com.microsoft.__Messages/<folder>/message_NNNNN.xml per
message (OPFMessageCopy* elements), attachments as separate members (OPFAttachmentURL),
plus contacts, calendar, tasks and notes. The ZIP central directory is read through a seekable
view of the Source (multi-GB archives are not loaded); each message XML is read with a size cap
and parsed only without a DTD. Attachments are hashed, never extracted or opened.
"""
import hashlib
import re
import zipfile
from collections.abc import Iterator
from typing import Any
from xml.etree import ElementTree as ET

from analizator.preview import blocks
from analizator.preview.blocks import MAX_ROWS, Block
from analizator.preview.html_text import html_to_text
from analizator.preview.mail_msg import RISKY, header_findings
from analizator.preview.plugin import NOLIST, Options, PreviewError, Source
from analizator.preview.pst import SourceFile
from analizator.preview.zipxml import parse_xml

NAME = "olm"
MAX_MEMBERS = 2_000_000
MAX_XML = 16 << 20
MAX_ATTACHMENT = 64 << 20
MAX_PROPS = 60
MESSAGE = re.compile(r"(?:^|/)com\.microsoft\.__Messages/(.+)/message_\d+\.xml$")
KINDS = {"contacts": "com.microsoft.__Contacts/", "calendar": "com.microsoft.__Calendar/",
         "tasks": "com.microsoft.__Tasks/", "notes": "com.microsoft.__Notes/"}
ADDRESSES = (("From", "OPFMessageCopyFromAddresses"), ("Sender", "OPFMessageCopySenderAddress"),
             ("To", "OPFMessageCopyToAddresses"), ("Cc", "OPFMessageCopyCCAddresses"),
             ("Bcc", "OPFMessageCopyBCCAddresses"), ("Reply-To", "OPFMessageCopyReplyToAddresses"))


def probe(head: bytes, name: str) -> int:
    if not head.startswith(b"PK\x03\x04"):
        return 0
    return 95 if name.lower().endswith(".olm") or b"com.microsoft.__" in head[:4096] else 0


def folder_of(member: str) -> str | None:
    """'account/folder' of a message member, None for anything else."""
    m = MESSAGE.search(member)
    if m is None:
        return None
    account = member.split("/")[1] if member.startswith("Accounts/") else member.split("/")[0]
    return f"{account}/{m.group(1)}"


def _addresses(el: ET.Element | None) -> str:
    if el is None:
        return ""
    out = []
    for a in el.iter("emailAddress"):
        name, addr = a.get("OPFContactEmailAddressName", ""), a.get("OPFContactEmailAddressAddress", "")
        out.append(f"{name} <{addr}>" if name and addr and name != addr else addr or name)
    return ", ".join(out)


def _text(email: ET.Element, tag: str) -> str:
    el = email.find(tag)
    return (el.text or "").strip() if el is not None else ""


class _File(SourceFile):
    """Seekable read-only file over the Source, as zipfile wants it."""

    def seekable(self) -> bool:
        return True

    def readable(self) -> bool:
        return True


class Archive:
    def __init__(self, src: Source) -> None:
        try:
            self.zf = zipfile.ZipFile(_File(src))  # type: ignore[arg-type]
            infos = self.zf.infolist()
        except (zipfile.BadZipFile, OSError, ValueError, EOFError) as exc:
            raise PreviewError(f"not a readable OLM (ZIP) archive: {exc}") from exc
        if len(infos) > MAX_MEMBERS:
            raise PreviewError(f"archive has {len(infos)} members (limit {MAX_MEMBERS})")
        self.infos = {i.filename: i for i in infos if not i.is_dir()}
        self.messages = sorted((f, n) for n in self.infos if (f := folder_of(n)) is not None)
        self.errors: list[str] = []

    def read(self, name: str, cap: int) -> bytes | None:
        info = self.infos.get(name)
        if info is None:
            return None
        try:
            with self.zf.open(info) as f:
                data = f.read(cap + 1)  # sizes in headers are not trusted (zip bombs)
        except (zipfile.BadZipFile, OSError, ValueError, EOFError, NotImplementedError, RuntimeError) as exc:
            self.errors.append(f"{name}: {exc}"[:300])
            return None
        if len(data) > cap:
            self.errors.append(f"{name}: larger than {cap} bytes, skipped")
            return None
        return data

    def email(self, name: str) -> ET.Element | None:
        data = self.read(name, MAX_XML)
        root = None if data is None else parse_xml(data, name, self.errors)
        if root is None:
            return None
        return root if root.tag == "email" else root.find("email")

    def counts(self) -> list[tuple[str, Any]]:
        accounts = sorted({f.split("/", 1)[0] for f, _ in self.messages})
        out: list[tuple[str, Any]] = [("format", "Outlook for Mac archive (.olm)"), ("accounts", ", ".join(accounts)),
                                      ("folders", len({f for f, _ in self.messages})), ("messages", len(self.messages))]
        for kind, marker in KINDS.items():
            out.append((kind, sum(1 for n in self.infos if marker in n and n.endswith(".xml"))))
        return out


def list_row(arc: Archive, i: int) -> list[Any]:
    folder, name = arc.messages[i]
    e = arc.email(name)
    if e is None:
        return [i + 1, folder, "", "", "<unreadable>", 0]
    atts = e.find("OPFMessageCopyAttachmentList")
    return [i + 1, folder, _text(e, "OPFMessageCopySentTime") or _text(e, "OPFMessageCopyReceivedTime"),
            _addresses(e.find("OPFMessageCopyFromAddresses")) or _addresses(e.find("OPFMessageCopySenderAddress")),
            _text(e, "OPFMessageCopySubject"), 0 if atts is None else len(atts.findall("messageAttachment"))]


def _attachments(arc: Archive, e: ET.Element, found: list[dict[str, str]]) -> list[list[Any]]:
    rows: list[list[Any]] = []
    atts = e.find("OPFMessageCopyAttachmentList")
    for a in [] if atts is None else atts.findall("messageAttachment")[:1000]:
        name, url = a.get("OPFAttachmentName", ""), a.get("OPFAttachmentURL", "")
        member = next((n for n in (url, url.lstrip("/")) if n in arc.infos), None)
        if member is None:  # URLs are relative to the account folder
            member = next((n for n in arc.infos if url and n.endswith("/" + url.lstrip("/"))), None)
        data = arc.read(member, MAX_ATTACHMENT) if member else None
        digest = hashlib.sha256(data).hexdigest() if data is not None else "not in archive" if not member else "too big"
        rows.append([name, a.get("OPFAttachmentContentType", ""), a.get("OPFAttachmentContentFileSize", "")
                     or (len(data) if data is not None else ""), digest, member or url])
        if name.lower().endswith(RISKY):
            found.append(blocks.finding("medium", "risky_attachment", f"attachment: {name}"))
    return rows


def message_blocks(arc: Archive, i: int) -> list[Block]:
    folder, name = arc.messages[i]
    e = arc.email(name)
    if e is None:
        return [blocks.error(f"message {i + 1} ({name}) cannot be read: " + "; ".join(arc.errors[-1:]))]
    props: list[tuple[str, Any]] = [("folder", folder), ("member", name)]
    props += [(label, v) for label, tag in ADDRESSES if (v := _addresses(e.find(tag)))]
    skip = {tag for _, tag in ADDRESSES} | {"OPFMessageCopyBody", "OPFMessageCopyHTMLBody",
                                            "OPFMessageCopyAttachmentList", "OPFMessageCopyInternetHeaders"}
    for child in list(e)[:MAX_PROPS]:
        value = (child.text or "").strip()
        if child.tag not in skip and len(child) == 0 and value:
            props.append((child.tag.removeprefix("OPFMessage").removeprefix("Copy"), value[:2000]))
    found: list[dict[str, str]] = []
    headers = _text(e, "OPFMessageCopyInternetHeaders")
    if headers:
        import email as email_mod

        found += header_findings(email_mod.message_from_string(headers))
    atts = _attachments(arc, e, found)
    body, links = _text(e, "OPFMessageCopyBody"), []
    html = _text(e, "OPFMessageCopyHTMLBody")
    if html:
        html_body, found_links, _, _ = html_to_text(html)
        body = body or html_body
        links = [list(x) for x in found_links]
    out: list[Block] = [blocks.properties(f"Message {i + 1}", props), blocks.findings("Findings", found)]
    if atts:
        out.append(blocks.table("Attachments (not extracted)", ["Name", "Type", "Size", "SHA-256", "Member"], atts))
    out.append(blocks.text("Body (plain text)", body, "olm"))
    if links:
        out.append(blocks.table("Links and remote resources (not opened)", ["Kind", "URL"], links))
    if headers:
        out.append(blocks.text("Transport headers", headers, "olm"))
    return out


def render(src: Source, opts: Options) -> Iterator[Block]:
    arc = Archive(src)
    yield blocks.properties("Outlook for Mac archive", arc.counts())
    if opts.query != NOLIST:
        folders: dict[str, int] = {}
        for f, _ in arc.messages:
            folders[f] = folders.get(f, 0) + 1
        yield blocks.table("Folders", ["Folder", "Messages"], [[f, n] for f, n in sorted(folders.items())])
        first = min(opts.offset, max(0, len(arc.messages) - 1))
        rows = [list_row(arc, i) for i in range(first, min(len(arc.messages), first + MAX_ROWS))]
        yield blocks.table("Messages", ["#", "Folder", "Date", "From", "Subject", "Attachments"], rows,
                           len(arc.messages) > first + MAX_ROWS)
    if arc.messages:
        index = min(opts.page, len(arc.messages) - 1)
        yield blocks.nav(index, len(arc.messages), "message")
        yield from message_blocks(arc, index)
    if arc.errors:
        yield blocks.error("; ".join(arc.errors[:20]))
