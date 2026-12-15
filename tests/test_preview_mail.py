import plistlib
from email.message import EmailMessage

from analizator.preview.html_text import html_to_text
from analizator.preview.mail import probe
from analizator.preview.mbox import spans
from tests.test_preview import preview

HTML = ('<html><head><style>p{}</style><script>alert(1)</script></head><body><p>Zapłać <b>teraz</b></p>'
        '<a href="https://evil.example/login">bank</a><img src="https://track.example/p.gif">'
        '<form action="https://evil.example/f"><input></form><div onclick="x()">x</div></body></html>')


def message(subject="Faktura", body="treść"):
    m = EmailMessage()
    m["From"] = '"bank@pko.pl" <alerts@evil.example>'
    m["To"] = "anna@example.pl"
    m["Reply-To"] = "zwrot@other.example"
    m["Subject"] = subject
    m["Date"] = "Sat, 12 Dec 2026 10:00:00 +0100"
    m["Received"] = "from mx.evil.example (1.2.3.4) by mx.example.pl; Sat, 12 Dec 2026 10:00:01 +0100"
    m["Authentication-Results"] = "mx.example.pl; spf=fail smtp.mailfrom=evil.example; dkim=none"
    m.set_content(body)
    m.add_alternative(HTML, subtype="html")
    m.add_attachment(b"MZ\x90\x00", maintype="application", subtype="octet-stream", filename="faktura.pdf.exe")
    return m.as_bytes()


def by_title(p):
    return {b.get("title"): b for b in p.blocks}


def test_html_to_text_lists_links_and_drops_scripts():
    text, links, scripts, forms = html_to_text(HTML)
    assert text == "Zapłać teraz\nbank\nx" and "alert" not in text
    assert ("link", "https://evil.example/login") in links and ("img src (blocked)", "https://track.example/p.gif") in links
    assert scripts == 2 and forms == 1


def test_eml_headers_body_attachments_findings():
    p = preview(message(), "m.eml")
    assert p.plugin == "mail"
    t = by_title(p)
    props = dict(map(tuple, t["Message"]["items"]))
    assert props["Subject"] == "Faktura" and props["Date (UTC)"] == "2026-12-12T09:00:00+00:00"
    kinds = {f["kind"]: f["severity"] for f in t["Findings"]["items"]}
    assert kinds["display_name_spoof"] == "medium" and kinds["reply_to_mismatch"] == "low"
    assert kinds["auth_fail"] == "medium" and kinds["risky_attachment"] == "high"
    assert {"remote_content", "html_script", "html_form"} <= set(kinds)
    att = t["Attachments (not extracted)"]["rows"][0]
    assert att[:3] == ["faktura.pdf.exe", "application/octet-stream", 4]
    assert t["Body (plain text)"]["text"].startswith("treść")
    assert t["Received chain (newest first)"]["rows"][0][1].startswith("from mx.evil.example")


def test_encoded_subject_and_html_only():
    m = EmailMessage()
    m["From"] = "a@b.pl"
    m["Subject"] = "=?utf-8?b?WmHFvMOzxYLEhw==?="
    m.set_content(HTML, subtype="html")
    p = preview(m.as_bytes(), "x.eml")
    t = by_title(p)
    assert dict(map(tuple, t["Message"]["items"]))["Subject"] == "Zażółć"
    assert t["Body (plain text)"]["text"].startswith("Zapłać teraz")


def test_emlx_trailer():
    msg = message()
    trailer = plistlib.dumps({"flags": 8590195713, "date-received": 1797000000})
    data = b"%d\n" % len(msg) + msg + trailer
    assert probe(data[:65536], "1234.emlx") == 85
    t = by_title(preview(data, "1234.emlx"))
    props = dict(map(tuple, t["Apple Mail"]["items"]))
    assert props["emlx flags"] == 8590195713 and props["message bytes"] == len(msg)
    assert dict(map(tuple, t["Message"]["items"]))["Subject"] == "Faktura"


def test_mbox_list_pages_and_from_quoting():
    from analizator.preview import run as prun
    from analizator.preview.plugin import Options
    from analizator.preview.validate import Collector
    from tests.test_preview import MemSource

    second = message("Drugi", "linia\n>From the start\n")
    data = b"From a@b Sat Dec 12 10:00:00 2026\n" + message() + b"\nFrom c@d Sat Dec 12 11:00:00 2026\n" + second
    assert len(spans(MemSource(data))) == 2
    p = preview(data, "Inbox.mbox")
    rows = by_title(p)["Messages"]["rows"]
    assert [r[3] for r in rows] == ["Faktura", "Drugi"]
    col = Collector()
    prun.emit(prun.render(MemSource(data, "Inbox.mbox"), "mail", Options(page=1)), "/i", col.add)
    t = by_title(col.result())
    assert dict(map(tuple, t["Message 2"]["items"]))["Subject"] == "Drugi"
    assert "\nFrom the start" in t["Body (plain text)"]["text"]


def test_garbage_mail_does_not_crash():
    for data in (b"From x\n\xff\xfe" * 100, b"Subject: =?bad?q?x?=\nDate: nonsense\n\nbody", b"9999\nFrom: a\n\n"):
        p = preview(data, "g.eml", plugin="mail")
        assert p.blocks
