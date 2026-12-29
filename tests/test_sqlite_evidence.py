"""Use native SQLite to build evidence, then read via the normal scan paths."""
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from analizator.artifacts.sqlite_evidence import open_evidence
from analizator.contracts.types import FileEntry
from analizator.plugins.standard import browsers, macos_messages

BROWSER = "/home/marcin/.mozilla/firefox/test.default-release/places.sqlite"
MESSAGES = "/Users/test/Library/Messages/chat.db"


class Evidence:
    def __init__(self, path: str, db: Path) -> None:
        self.db = db
        self.path = path
        self.max_read = 0

    def _file(self, path: str) -> Path:
        if path not in (self.path, self.path + "-wal"):
            raise AssertionError(f"unrelated file read: {path}")
        return self.db.with_name(self.db.name + path[len(self.path):])

    def stat(self, path: str) -> FileEntry:
        return FileEntry(path, 1, "file", self._file(path).stat().st_size)

    def read(self, path: str, offset: int, length: int) -> bytes:
        self.max_read = max(self.max_read, length)
        with self._file(path).open("rb") as f:
            f.seek(offset)
            return f.read(length)


def _browser(conn: sqlite3.Connection) -> None:
    conn.executescript("""
        CREATE TABLE moz_places(id INTEGER PRIMARY KEY, url TEXT);
        CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER);
    """)


def _visit(conn: sqlite3.Connection, label: str) -> None:
    p = conn.execute("INSERT INTO moz_places(url) VALUES(?)", (label,)).lastrowid
    conn.execute("INSERT INTO moz_historyvisits(place_id, visit_date) VALUES(?, ?)", (p, 1_700_000_000_000_000 + p))


def test_large_browser_sqlite_beyond_old_limit(tmp_path):
    p = tmp_path / "large"
    with closing(sqlite3.connect(p)) as conn:
        conn.execute("CREATE TABLE payload(bytes BLOB)")
        for _ in range(260):
            conn.execute("INSERT INTO payload VALUES(zeroblob(1048576))")
            conn.commit()
        # New history tables are allocated after the unrelated >256 MiB data.
        _browser(conn)
        _visit(conn, "beyond-old-cap")
        conn.commit()
    fs = Evidence(BROWSER, p)
    entry = fs.stat(BROWSER)
    assert entry.size > 256 << 20
    errors = []
    visit, = browsers.scan_browsers(fs, [entry], errors)
    assert visit.data["url"] == "beyond-old-cap"
    assert fs.max_read <= 128 << 10
    assert errors == []


@pytest.mark.parametrize("route", ["browser", "deep", "messages"])
def test_wal_scan_uses_only_committed_frames(tmp_path, route):
    p = tmp_path / "wal-db"
    path = MESSAGES if route == "messages" else BROWSER
    with closing(sqlite3.connect(p)) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA wal_autocheckpoint=0")
        conn.execute("PRAGMA cache_size=12")
        conn.execute("CREATE TABLE payload(bytes BLOB)")
        if route == "messages":
            conn.execute("CREATE TABLE message(ROWID INTEGER PRIMARY KEY, date, text)")
        else:
            _browser(conn)

        def insert(label):
            if route == "messages":
                conn.execute("INSERT INTO message(date, text) VALUES(700000000,?)", (label,))
            else:
                _visit(conn, label)

        # One real WAL exceeds the old upper bound; both other routes use the same opener.
        if route == "browser":
            for _ in range(66):
                conn.execute("INSERT INTO payload VALUES(zeroblob(1048576))")
                conn.commit()
        insert("committed")
        conn.commit()
        wal = p.with_name(p.name + "-wal")
        committed_size = wal.stat().st_size
        if route == "browser":
            assert committed_size > 64 << 20
        insert("not committed")
        conn.execute("INSERT INTO payload VALUES(zeroblob(1048576))")
        assert wal.stat().st_size > committed_size  # dirty page spill, no commit
        before = (p.stat().st_size, p.stat().st_mtime_ns, wal.stat().st_mtime_ns)
        fs = Evidence(path, p)
        errors = []
        entry = fs.stat(path)
        if route == "messages":
            hit, = macos_messages.scan_messages(fs, [entry], errors)
            assert hit.data["text"] == "committed"
        else:
            hits = (browsers.deep_history(fs, entry, errors) if route == "deep" else
                    browsers.scan_browsers(fs, [entry], errors))
            hit, = hits
            assert hit.data["url"] == "committed"
        assert any("uncommitted WAL frames" in reason for reason in errors)
        assert before == (p.stat().st_size, p.stat().st_mtime_ns, wal.stat().st_mtime_ns)
        assert fs.max_read <= 128 << 10


def test_corrupt_wal_keeps_last_valid_commit_and_warns(tmp_path):
    p = tmp_path / "db"
    bad = tmp_path / "bad"
    with closing(sqlite3.connect(p)) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        _browser(conn)
        _visit(conn, "first")
        conn.commit()
        wal = p.with_name(p.name + "-wal")
        first = wal.stat().st_size
        _visit(conn, "second")
        conn.commit()
        raw = bytearray(wal.read_bytes())
        raw[first + 24] ^= 0x80
        bad.write_bytes(p.read_bytes())
        bad.with_name(bad.name + "-wal").write_bytes(raw)
    fs = Evidence(BROWSER, bad)
    errors = []
    hit, = browsers.scan_browsers(fs, [fs.stat(BROWSER)], errors)
    assert hit.data["url"] == "first"
    assert any("damaged or truncated WAL tail" in reason for reason in errors)


def test_no_sql_writes_attach_or_extension_load(tmp_path):
    p = tmp_path / "db"
    with closing(sqlite3.connect(p)) as con:
        con.execute("CREATE TABLE data(x)")
        con.execute("INSERT INTO data VALUES(42)")
        con.commit()
    fs = Evidence("/test.db", p)
    errors = []
    with closing(open_evidence(fs, fs.stat("/test.db"), errors)) as con:
        assert list(con.execute("SELECT x FROM data")) == [(42,)]
        for q in (
            "INSERT INTO data VALUES (99)",
            "PRAGMA query_only=OFF",
            "ATTACH DATABASE 'escape.sqlite' AS extra",
            "SELECT load_extension('untrusted')",
            "CREATE TEMP TABLE extra(id)",
        ):
            with pytest.raises(sqlite3.DatabaseError):
                list(con.execute(q))
        assert list(con.execute("SELECT x FROM data")) == [(42,)]
    assert not errors


def test_missing_wal_and_short_main_are_not_reported_as_covered(tmp_path):
    p = tmp_path / "db"
    with closing(sqlite3.connect(p)) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        _browser(conn)
        _visit(conn, "checkpointed")
        conn.commit()
    fs = Evidence(BROWSER, p)
    errors = []
    hit, = browsers.scan_browsers(fs, [fs.stat(BROWSER)], errors)
    assert hit.data["url"] == "checkpointed"
    assert any("only the main database could be analyzed" in warning for warning in errors)
    declared = fs.stat(BROWSER)
    with p.open("r+b") as fh:
        fh.truncate(declared.size // 2)
    errors.clear()
    assert not list(browsers.scan_browsers(fs, [declared], errors))
    assert any("short read" in warning and BROWSER in warning for warning in errors)


def test_wal_shrink_and_regrowth_agree_with_native_reader(tmp_path):
    p = tmp_path / "db"
    fs = Evidence("/test.db", p)
    with closing(sqlite3.connect(p)) as sqlite:
        sqlite.execute("PRAGMA auto_vacuum=FULL")
        sqlite.execute("PRAGMA journal_mode=WAL")
        sqlite.execute("PRAGMA wal_autocheckpoint=0")
        sqlite.executescript("CREATE TABLE sample(val); CREATE TABLE extra(b);")
        sqlite.execute("INSERT INTO extra VALUES(zeroblob(524288))")
        sqlite.commit()
        large_size = sqlite.execute("PRAGMA page_count").fetchone()[0]
        sqlite.execute("DROP TABLE extra")
        sqlite.commit()
        shrink_size = sqlite.execute("PRAGMA page_count").fetchone()[0]
        assert large_size > shrink_size
        sqlite.execute("INSERT INTO sample VALUES(zeroblob(131072))")
        sqlite.commit()
        query = "SELECT count(*), sum(length(val)) FROM sample"
        errors = []
        with closing(open_evidence(fs, fs.stat(fs.path), errors)) as con:
            assert list(con.execute(query)) == sqlite.execute(query).fetchall()
        assert not errors
