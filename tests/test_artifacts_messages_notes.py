# FILE: tests/test_artifacts_messages_notes.py
import gzip
import sqlite3

from analizator.contracts.types import FileEntry
from analizator.plugins.standard.macos_messages import scan_messages, typedstream_text
from analizator.plugins.standard.macos_notes import note_text, scan_notes

UNIX = 1_700_000_000
COCOA = UNIX - 978_307_200
CHAT = "/Users/anna/Library/Messages/chat.db"
NOTES = "/Users/anna/Library/Group Containers/group.com.apple.notes/NoteStore.sqlite"


class FakeFs:
    def __init__(self, files):
        self.files = files

    def read(self, path, offset, size):
        return self.files[path][offset:offset + size]


def db(tmp_path, name, sql, params=()) -> bytes:
    p = tmp_path / name
    con = sqlite3.connect(p)
    con.executescript(sql)
    for q, args in params:
        con.execute(q, args)
    con.commit()
    con.close()
    return p.read_bytes()


def run(scan, files):
    errors: list[str] = []
    entries = [FileEntry(p, i, "file", len(d)) for i, (p, d) in enumerate(files.items())]
    return list(scan(FakeFs(files), entries, errors)), errors


def typedstream(s: str) -> bytes:
    body = s.encode()
    n = bytes([len(body)]) if len(body) < 0x80 else b"\x81" + len(body).to_bytes(2, "little")
    return b"\x04\x0bstreamtyped\x81\xe8\x03\x84\x01@\x84\x84\x84\x12NSAttributedString\x00\x84\x84\x08NSObject" \
           b"\x00\x85\x92\x84\x84\x84\x08NSString\x01\x94\x84\x01+" + n + body + b"\x86\x84\x02iI"


def test_typedstream_text_short_and_long():
    assert typedstream_text(typedstream("cześć")) == "cześć"
    assert typedstream_text(typedstream("x" * 300)) == "x" * 300
    assert typedstream_text(b"garbage") is None and typedstream_text(None) is None


def test_chat_db_messages_peers_chats_attachments(tmp_path):
    data = db(tmp_path, "chat.db", """
        CREATE TABLE handle (ROWID INTEGER PRIMARY KEY, id TEXT, service TEXT);
        CREATE TABLE chat (ROWID INTEGER PRIMARY KEY, chat_identifier TEXT);
        CREATE TABLE message (ROWID INTEGER PRIMARY KEY, guid TEXT, text TEXT, attributedBody BLOB,
                              handle_id INTEGER, service TEXT, date INTEGER, date_read INTEGER,
                              is_from_me INTEGER);
        CREATE TABLE chat_message_join (chat_id INTEGER, message_id INTEGER);
        CREATE TABLE attachment (ROWID INTEGER PRIMARY KEY, filename TEXT, mime_type TEXT, total_bytes INTEGER);
        CREATE TABLE message_attachment_join (message_id INTEGER, attachment_id INTEGER);
        INSERT INTO handle VALUES (1, '+48123456789', 'iMessage');
        INSERT INTO chat VALUES (5, '+48123456789');
        INSERT INTO chat_message_join VALUES (5, 1), (5, 2);
        INSERT INTO attachment VALUES (9, '~/Library/Messages/Attachments/a/b/x.jpg', 'image/jpeg', 4096);
        INSERT INTO message_attachment_join VALUES (2, 9);""", [
        ("INSERT INTO message VALUES (1, 'g1', 'old style', NULL, 1, 'SMS', ?, 0, 0)", (COCOA,)),
        ("INSERT INTO message VALUES (2, 'g2', NULL, ?, 1, 'iMessage', ?, ?, 1)",
         (typedstream("spotkanie o 10"), COCOA * 10**9 + 5, (COCOA + 60) * 10**9))])
    arts, errors = run(scan_messages, {CHAT: data})
    assert errors == [] and [a.data["text"] for a in arts] == ["old style", "spotkanie o 10"]
    a, b = arts
    assert a.timestamp_ns == UNIX * 10**9 and a.data["peer"] == "+48123456789" and a.data["chat"] == "+48123456789"
    assert a.data["from_me"] is False and a.data["user"] == "anna" and a.data["read_ns"] is None
    assert b.timestamp_ns == UNIX * 10**9 + 5 and b.data["from_me"] and b.data["read_ns"] == (UNIX + 60) * 10**9
    assert b.data["attachments"] == [{"filename": "~/Library/Messages/Attachments/a/b/x.jpg",
                                      "mime_type": "image/jpeg", "total_bytes": 4096}]


def _pb(field: int, payload: bytes) -> bytes:
    n, out = len(payload), b""
    while True:
        out += bytes([(n & 0x7F) | (0x80 if n > 0x7F else 0)])
        n >>= 7
        if not n:
            break
    return bytes([field << 3 | 2]) + out + payload


def note_blob(s: str) -> bytes:
    note = b"\x08\x01" + _pb(2, s.encode())  # varint field 1 before the text
    return gzip.compress(_pb(1, b"x") + _pb(2, b"\x08\x00" + _pb(3, note)))


def test_notes_title_dates_and_body(tmp_path):
    assert note_text(note_blob("lista: hasło do VPN")) == "lista: hasło do VPN"
    assert note_text(b"\x1f\x8bbroken") is None and note_text(None) is None
    data = db(tmp_path, "n.sqlite", """
        CREATE TABLE ZICCLOUDSYNCINGOBJECT (Z_PK INTEGER PRIMARY KEY, ZTITLE1 TEXT, ZCREATIONDATE3 REAL,
                                            ZMODIFICATIONDATE1 REAL, ZNOTEDATA INTEGER);
        CREATE TABLE ZICNOTEDATA (Z_PK INTEGER PRIMARY KEY, ZDATA BLOB, ZNOTE INTEGER);""", [
        ("INSERT INTO ZICNOTEDATA VALUES (3, ?, 1)", (note_blob("x" * 200 + " koniec"),)),
        ("INSERT INTO ZICCLOUDSYNCINGOBJECT VALUES (1, 'Plan', ?, ?, 3)", (COCOA, COCOA + 10)),
        ("INSERT INTO ZICCLOUDSYNCINGOBJECT VALUES (2, 'folder', NULL, NULL, NULL)", ())])
    (n,), errors = run(scan_notes, {NOTES: data, "/Users/anna/NoteStore.sqlite": data})
    assert errors == [] and n.data["title"] == "Plan" and n.data["text"].endswith(" koniec")
    assert n.timestamp_ns == (UNIX + 10) * 10**9 and n.data["created_ns"] == UNIX * 10**9
    _, errors = run(scan_notes, {NOTES: db(tmp_path, "bad.sqlite", "CREATE TABLE t (x);")})
    assert len(errors) == 1
