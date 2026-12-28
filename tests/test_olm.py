# FILE: tests/test_olm.py
"""Outlook for Mac archives (.olm, T-055d): preview plugin, detector `mail`, Mail tab model."""
import hashlib
import io
import zipfile

from analizator.contracts.types import FileEntry
from analizator.gui.mail_model import PLUGIN, Store, split
from analizator.plugins.standard.mail_stores import scan_mail, sniff
from analizator.preview import run as prun
from analizator.preview.olm import folder_of
from analizator.preview.plugin import NOLIST, Options
from analizator.preview.validate import Collector
from tests.test_preview import MemSource

ACC = "Accounts/jan@example.com"
PDF = b"%PDF-1.7 umowa"


def email_xml(subject: str, frm: str, sent: str, attachments: str = "", html: str = "") -> bytes:
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<emails><email>
<OPFMessageCopySubject>{subject}</OPFMessageCopySubject>
<OPFMessageCopySentTime>{sent}</OPFMessageCopySentTime>
<OPFMessageCopyFromAddresses><emailAddress OPFContactEmailAddressAddress="{frm}" OPFContactEmailAddressName="Nadawca"/></OPFMessageCopyFromAddresses>
<OPFMessageCopyToAddresses><emailAddress OPFContactEmailAddressAddress="jan@example.com" OPFContactEmailAddressName="jan@example.com"/></OPFMessageCopyToAddresses>
<OPFMessageCopyMessageID>&lt;{subject}@example.com&gt;</OPFMessageCopyMessageID>
<OPFMessageGetIsRead>1</OPFMessageGetIsRead>
<OPFMessageCopyBody>Tresc {subject}</OPFMessageCopyBody>
<OPFMessageCopyHTMLBody>{html}</OPFMessageCopyHTMLBody>
<OPFMessageCopyAttachmentList>{attachments}</OPFMessageCopyAttachmentList>
</email></emails>""".encode()


def olm() -> bytes:
    att = ('<messageAttachment OPFAttachmentName="umowa.pdf" OPFAttachmentContentType="application/pdf" '
           'OPFAttachmentURL="com.microsoft.__Attachments/umowa.pdf"/>'
           '<messageAttachment OPFAttachmentName="faktura.pdf.exe" OPFAttachmentURL="com.microsoft.__Attachments/missing"/>')
    html = "&lt;p&gt;Zobacz &lt;a href='https://evil.example/x'&gt;link&lt;/a&gt;&lt;/p&gt;"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("Categories.xml", "<categories/>")
        z.writestr(f"{ACC}/com.microsoft.__Messages/Inbox/message_00000.xml",
                   email_xml("Oferta", "a@firma.pl", "2026-11-20T10:00:00", att, html))
        z.writestr(f"{ACC}/com.microsoft.__Messages/Inbox/message_00001.xml",
                   email_xml("Spotkanie", "b@firma.pl", "2026-11-21T09:30:00"))
        z.writestr(f"{ACC}/com.microsoft.__Messages/Sent Items/message_00000.xml",
                   b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><emails><email/></emails>')
        z.writestr(f"{ACC}/com.microsoft.__Attachments/umowa.pdf", PDF)
        z.writestr(f"{ACC}/com.microsoft.__Contacts/Contacts/contact_00000.xml", "<contacts/>")
        z.writestr(f"{ACC}/com.microsoft.__Calendar/Calendar/event_00000.xml", "<appointments/>")
    return buf.getvalue()


def render(data: bytes, **opts: object) -> dict:
    col = Collector()
    prun.emit(prun.render(MemSource(data, "archive.olm"), "auto", Options(**opts)), "/archive.olm", col.add)  # type: ignore[arg-type]
    res = col.result()
    assert res.plugin == "olm"
    return {b.get("title"): b for b in res.blocks}


def test_folder_of() -> None:
    assert folder_of(f"{ACC}/com.microsoft.__Messages/Inbox/Sub/message_00012.xml") == "jan@example.com/Inbox/Sub"
    assert folder_of("Local/com.microsoft.__Messages/Drafts/message_00001.xml") == "Local/Drafts"
    assert folder_of(f"{ACC}/com.microsoft.__Attachments/x.xml") is None


def test_preview_list_and_message() -> None:
    t = render(olm())
    info = dict(map(tuple, t["Outlook for Mac archive"]["items"]))
    assert (info["messages"], info["folders"], info["contacts"], info["calendar"]) == (3, 2, 1, 1)
    rows = t["Messages"]["rows"]
    assert [r[4] for r in rows] == ["Oferta", "Spotkanie", "<unreadable>"]  # DTD refused
    assert rows[0][3] == "Nadawca <a@firma.pl>" and rows[0][5] == 2
    msg = dict(map(tuple, t["Message 1"]["items"]))
    assert msg["From"] == "Nadawca <a@firma.pl>" and msg["SentTime"] == "2026-11-20T10:00:00"
    assert msg["To"] == "jan@example.com" and msg["GetIsRead"] == "1"
    atts = t["Attachments (not extracted)"]["rows"]
    assert atts[0][3] == hashlib.sha256(PDF).hexdigest() and atts[1][3] == "not in archive"
    assert any(f["kind"] == "risky_attachment" for f in t["Findings"]["items"])
    assert t["Body (plain text)"]["text"] == "Tresc Oferta"
    assert ["link", "https://evil.example/x"] in [list(r) for r in t["Links and remote resources (not opened)"]["rows"]]


def test_preview_pages_offset_nolist() -> None:
    t = render(olm(), page=1, offset=1, query=NOLIST)
    assert "Messages" not in t and "Message 2" in t
    t = render(olm(), offset=1)
    assert [r[0] for r in t["Messages"]["rows"]] == [2, 3]
    col = Collector()
    prun.emit(prun.render(MemSource(olm(), "a.olm"), "olm", Options(page=2)), "/a.olm", col.add)
    errs = [b["message"] for b in col.result().blocks if b["type"] == "error"]
    assert errs[0].startswith("message 3") and "DTD refused" in errs[0]


def test_detector_and_mail_tab_model() -> None:
    data = olm()
    path = "/Users/jan/Documents/Outlook Archive.olm"

    class Fs:
        fs_type = "fake"

        def read(self, p: str, offset: int, size: int) -> bytes:
            return (data if p == path else b"MZ\x90\x00")[offset:offset + size]

    entries = [FileEntry(path, 5, "file", len(data), mtime_ns=10**18), FileEntry("/x/fake.olm", 6, "file", 4)]
    errors: list[str] = []
    arts = list(scan_mail(Fs(), entries, errors))  # type: ignore[arg-type]
    assert [(a.source_path, a.data["format"], a.data["client"]) for a in arts] == [(path, "olm", "Outlook for Mac")]
    assert sniff(data[:4096], "a.olm") == "olm" and sniff(data[:4096], "a.zip") is None
    assert Store(path, "olm", False).plugin == "olm" == PLUGIN["olm"]
    col = Collector()
    prun.emit(prun.render(MemSource(data, "a.olm"), "olm", Options()), "/a.olm", col.add)
    page = split(col.result())
    assert page.has_list and len(page.rows) == 3 and page.rows[1]["subject"] == "Spotkanie"
    assert any(b.get("title") == "Message 1" for b in page.message.blocks)
