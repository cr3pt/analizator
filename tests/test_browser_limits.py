"""Browser result limits must not silently discard the most recent records."""
import sqlite3

import pytest

from analizator.contracts.types import FileEntry
from analizator.plugins.standard import browsers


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
def test_visits_keep_newest_and_warn_without_leaking_urls(monkeypatch, path, ddl, urls, visits, stamp, browser):
    monkeypatch.setattr(browsers, "MAX_ROWS", 2)
    with sqlite3.connect(":memory:") as con:
        con.executescript(ddl)
        con.executemany(f"INSERT INTO {urls} VALUES (?, ?)", [
            (i, f"https://secret.invalid/{i}") for i in range(1, 6)
        ])
        # Equal-time ties select the greatest visit id; unknown/malformed values
        # must not crowd genuine dated evidence out of the selected window.
        con.executemany(f"INSERT INTO {visits} VALUES (?, ?, ?)", [
            (12, 2, stamp + 1), (10, 1, stamp), (13, 3, stamp + 1),
            (14, 4, stamp + 2), (15, 5, "invalid"),
        ])
        data = con.serialize()
    errors = []
    fs = MemFs(path, data)
    entry = FileEntry(path, 1, "file", len(data))
    result = list(browsers.scan_browsers(fs, [entry], errors))
    assert [a.data["url"] for a in result] == ["https://secret.invalid/3", "https://secret.invalid/4"]
    assert result[0].timestamp_ns < result[1].timestamp_ns
    assert errors == [f"{path}: {browser} visits exceeds 2 records; only the newest records were read"]
    # DEEP reuses the same SQLite reader and carries the same limitation.
    errors.clear()
    hits = list(browsers.deep_history(fs, entry, errors))
    assert [a.data["url"] for a in hits] == [a.data["url"] for a in result]
    assert len(errors) == 1 and "https://" not in errors[0]


def test_exact_limit_is_not_truncation(monkeypatch):
    monkeypatch.setattr(browsers, "MAX_ROWS", 2)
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


def test_chromium_limits_prioritize_redirects_for_selected_downloads(monkeypatch):
    monkeypatch.setattr(browsers, "MAX_ROWS", 2)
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
    assert [a.data["target_path"] for a in records] == ["/newer", "/latest"]
    assert [a.data["urls"] for a in records] == [[], ["latest0", "latest1"]]
    assert len(errors) == 2
    assert any("redirect" in error for error in errors)
    assert any("only the newest" in error for error in errors)


def test_one_redirect_chain_has_an_explicit_limit(monkeypatch):
    monkeypatch.setattr(browsers, "MAX_ROWS", 100)
    with sqlite3.connect(":memory:") as con:
        con.executescript("""
            CREATE TABLE downloads(id, target_path, start_time);
            CREATE TABLE downloads_url_chains(id, chain_index, url);
            INSERT INTO downloads VALUES (1, '/file', 13340000000000000);
        """)
        con.executemany("INSERT INTO downloads_url_chains VALUES (1, ?, ?)", [(i, f"url{i}") for i in reversed(range(22))])
        errors = []
        item, = browsers.chromium(con, "/History", "/home/test", "chromium", "Default", errors)
    assert item.data["urls"] == [f"url{i}" for i in range(20)]
    assert errors == ["/History: Chromium download redirect chain exceeds 20 rows; redirect coverage is partial"]
