"""Browser histories keep every supported record."""
import sqlite3

import pytest

from analizator.artifacts.leveldb import Record
from analizator.contracts.types import FileEntry
from analizator.plugins.standard import browsers, chromium_webstorage


class MemFs:
    """Expose the exact immutable SQLite image to the normal parser."""

    def __init__(self, path: str, data: bytes):
        self.path, self.data = path, data

    def read(self, path: str, offset: int, length: int) -> bytes:
        assert path == self.path
        return self.data[offset:offset + length]


VISITS = [
    (
        "/Users/test/Library/Safari/History.db",
        "CREATE TABLE history_items(id, url); CREATE TABLE history_visits(id, history_item, visit_time);",
        "history_items",
        "history_visits",
        723_000_000,
        "Safari",
    ),
    (
        "/home/test/.mozilla/firefox/test.default-release/places.sqlite",
        "CREATE TABLE moz_places(id, url); CREATE TABLE moz_historyvisits(id, place_id, visit_date);",
        "moz_places",
        "moz_historyvisits",
        1_700_000_000_000_000,
        "Firefox",
    ),
    (
        "/home/test/.config/chromium/Default/History",
        "CREATE TABLE urls(id, url); CREATE TABLE visits(id, url, visit_time);",
        "urls",
        "visits",
        13_340_000_000_000_000,
        "Chromium",
    ),
]


@pytest.mark.parametrize(("path", "ddl", "urls", "visits", "stamp", "browser"), VISITS)
def test_all_visits_keep_chronological_order(path, ddl, urls, visits, stamp, browser):
    with sqlite3.connect(":memory:") as con:
        con.executescript(ddl)
        con.executemany(f"INSERT INTO {urls} VALUES (?, ?)", [
            (i, f"https://secret.invalid/{i}") for i in range(1, 6)
        ])
        # Equal-time ties sort by id. Dated and unknown visits are both reported.
        con.executemany(f"INSERT INTO {visits} VALUES (?, ?, ?)", [
            (12, 2, stamp + 1), (10, 1, stamp), (13, 3, stamp + 1),
            (14, 4, stamp + 2), (15, 5, "invalid"),
        ])
        data = con.serialize()
    errors = []
    fs = MemFs(path, data)
    entry = FileEntry(path, 1, "file", len(data))
    result = list(browsers.scan_browsers(fs, [entry], errors))
    assert [a.data["url"] for a in result] == [f"https://secret.invalid/{i}" for i in [5, 1, 2, 3, 4]]
    assert result[0].timestamp_ns is None
    assert result[1].timestamp_ns < result[2].timestamp_ns
    assert not errors
    # DEEP reuses the same SQLite reader.
    errors.clear()
    hits = list(browsers.deep_history(fs, entry, errors))
    assert [a.data["url"] for a in hits] == [a.data["url"] for a in result]
    assert not errors


def test_unbounded_safari_records_are_ordered():
    with sqlite3.connect(":memory:") as con:
        con.executescript("""
            CREATE TABLE history_items(id, url);
            CREATE TABLE history_visits(id, history_item, visit_time);
            INSERT INTO history_items VALUES (1, 'one'), (2, 'two');
            INSERT INTO history_visits VALUES (2, 2, 723000001), (1, 1, 723000000);
        """)
        errors = []
        visits = list(browsers.safari(con, "/History.db", "/home/test", errors))
    assert [a.data["url"] for a in visits] == ["one", "two"]
    assert not errors


def test_chromium_keeps_redirects_for_all_downloads():
    with sqlite3.connect(":memory:") as con:
        con.executescript("""
            CREATE TABLE downloads(id, target_path, start_time);
            CREATE TABLE downloads_url_chains(id, chain_index, url);
            INSERT INTO downloads VALUES
                (2, '/latest', 13340000000000002), (4, '/newer', 13340000000000001),
                (1, '/oldest', 13340000000000000);
            INSERT INTO downloads_url_chains VALUES
                (1, 0, 'oldest0'), (1, 1, 'oldest1'), (1, 2, 'oldest2'),
                (4, 0, 'newer0'), (2, 1, 'latest1'), (2, 0, 'latest0');
        """)
        errors = []
        records = list(browsers.chromium(con, "/History", "/home/test", "chromium", "Default", errors))
    assert [a.data["target_path"] for a in records] == ["/oldest", "/newer", "/latest"]
    assert [a.data["urls"] for a in records] == [["oldest0", "oldest1", "oldest2"], ["newer0"], ["latest0", "latest1"]]
    assert not errors


def test_long_redirect_chain_keeps_all_items():
    with sqlite3.connect(":memory:") as con:
        con.executescript("""
            CREATE TABLE downloads(id, target_path, start_time);
            CREATE TABLE downloads_url_chains(id, chain_index, url);
            INSERT INTO downloads VALUES (1, '/file', 13340000000000000);
        """)
        con.executemany("INSERT INTO downloads_url_chains VALUES (1, ?, ?)", [(i, f"url{i}") for i in reversed(range(22))])
        errors = []
        item, tail = browsers.chromium(con, "/History", "/home/test", "chromium", "Default", errors)
    assert item.data["urls"] == [f"url{i}" for i in range(20)]
    assert tail.kind == "browser_download_redirects"
    assert tail.data["download_id"] == item.data["download_id"]
    assert tail.data["urls"] == ["url20", "url21"]
    assert not errors


def test_large_leveldb_file_is_read_and_warnings_include_evidence_path(monkeypatch):
    directory = "/home/test/.config/chromium/Default/Local Storage/leveldb"
    path = directory + "/000002.log"
    size = (512 << 20) + 1
    entry = FileEntry(path, 1, "file", size)

    def fake_iter_file(got_path, read, got_size, errors):
        assert got_path == path and got_size == size
        yield Record(b"_https://example.invalid\0\x01key", b"\x01value", 1, "log", 0)
        errors.append("synthetic read warning")

    monkeypatch.setattr(chromium_webstorage, "iter_file", fake_iter_file)
    errors = []
    item, = chromium_webstorage.scan_webstorage(object(), [entry], errors)
    assert item.data["value"] == "value"
    assert errors == [f"{path}: synthetic read warning"]
