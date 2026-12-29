"""Regression cases for evidence rows previously truncated by fixed totals."""
import plistlib
import sqlite3

from analizator.contracts.types import FileEntry
from analizator.plugins.standard import macos_messages, macos_system

CHAT = "/Users/examiner/Library/Messages/chat.db"
INSTALL = "/Library/Receipts/InstallHistory.plist"


class Volume:
    def __init__(self, content):
        self.content = content

    def stat(self, path):
        if path not in self.content:
            raise FileNotFoundError(path)
        return FileEntry(path, 1, "file", len(self.content[path]))

    def read(self, path, offset, size):
        return self.content[path][offset:offset + size]


def _scan(scanner, path, content):
    fs = Volume(content)
    errors = []
    results = list(scanner(fs, [fs.stat(path)], errors))
    return results, errors


def test_messages_and_attachments_do_not_stop_at_total_row_bound(tmp_path, monkeypatch):
    # Old code would lose messages and attachments once this total was reached.
    monkeypatch.setattr(macos_messages, "MAX_ROWS", 2, raising=False)
    monkeypatch.setattr(macos_messages, "ATTACHMENT_BATCH", 2, raising=False)
    path = tmp_path / "chat.db"
    with sqlite3.connect(path) as con:
        con.executescript("""
            CREATE TABLE message (ROWID INTEGER PRIMARY KEY, date INTEGER, text TEXT);
            CREATE TABLE attachment (ROWID INTEGER PRIMARY KEY, filename TEXT);
            CREATE TABLE message_attachment_join (message_id INTEGER, attachment_id INTEGER);
            INSERT INTO message VALUES (1, 200, 'a'), (2, 100, 'b'), (3, 300, 'c');
            INSERT INTO attachment VALUES (1, 'one'), (2, 'two'), (3, 'three'), (4, 'four'), (5, 'five');
            INSERT INTO message_attachment_join VALUES (3, 5), (1, 4), (1, 1), (1, 3), (1, 2);
        """)
    results, errors = _scan(macos_messages.scan_messages, CHAT, {CHAT: path.read_bytes()})
    assert not errors
    messages = [row for row in results if row.kind == "message"]
    assert {row.data["text"] for row in messages} == {"a", "b", "c"}
    first = next(row for row in messages if row.data["rowid"] == 1)
    assert first.data["attachments_continued"] is True
    assert [a["filename"] for a in first.data["attachments"]] == ["one", "two"]
    [batch] = [row for row in results if row.kind == "message_attachment_batch"]
    assert batch.data["message_rowid"] == 1 and batch.data["offset"] == 2
    assert [a["filename"] for a in batch.data["attachments"]] == ["three", "four"]
    assert messages[-1].data["attachments"] == [{"filename": "five"}]


def test_messages_includes_committed_wal_or_explicitly_reports_missing_sidecar(tmp_path):
    p = tmp_path / "chat.db"
    with sqlite3.connect(p) as con:
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("CREATE TABLE message (ROWID INTEGER PRIMARY KEY, date INTEGER, text TEXT)")
        con.execute("INSERT INTO message (date,text) VALUES (10,'before')")
        con.commit()
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
        con.execute("INSERT INTO message (date,text) VALUES (20,'committed from WAL')")
        con.commit()
        main, wal = p.read_bytes(), p.with_suffix(".db-wal").read_bytes()
    rows, errors = _scan(macos_messages.scan_messages, CHAT, {CHAT: main, CHAT + "-wal": wal})
    assert not errors and [r.data["text"] for r in rows] == ["before", "committed from WAL"]
    rows, errors = _scan(macos_messages.scan_messages, CHAT, {CHAT: main})
    assert [r.data["text"] for r in rows] == ["before"]
    assert len(errors) == 1 and "only the main database could be analyzed" in errors[0]


def test_install_history_reports_every_entry_and_packages_across_artifact_batches(monkeypatch):
    monkeypatch.setattr(macos_system, "MAX_EVENTS", 2, raising=False)
    monkeypatch.setattr(macos_system, "PACKAGE_BATCH", 2, raising=False)
    data = plistlib.dumps([
        {"displayName": "first", "packageIdentifiers": ["one", "two", "three", "four", "five"]},
        {"displayName": "second"},
        {"displayName": "third"},
    ])
    results, errors = _scan(macos_system.scan_system, INSTALL, {INSTALL: data})
    assert not errors
    events = [r for r in results if r.kind == "install_event"]
    assert [r.data["name"] for r in events] == ["first", "second", "third"]
    first = events[0].data
    assert first["packages"] == ["one", "two"] and first["packages_continued"]
    batches = [r for r in results if r.kind == "install_packages_batch"]
    assert [r.data["offset"] for r in batches] == [2, 4]
    assert [p for r in batches for p in r.data["packages"]] == ["three", "four", "five"]
    assert all(r.data["install_index"] == first["install_index"] for r in batches)


def test_install_history_does_not_treat_short_read_as_complete():
    data = plistlib.dumps([{"displayName": "first"}])
    rows, errors = _scan(macos_system.scan_system, INSTALL, {INSTALL: data})
    assert not errors and len(rows) == 1
    fs = Volume({INSTALL: data})
    errors = []
    assert list(macos_system.scan_system(fs, [FileEntry(INSTALL, 1, "file", len(data) + 10)], errors)) == []
    assert len(errors) == 1 and "incomplete plist read" in errors[0]
