# FILE: tests/test_artifacts_browsers.py
import plistlib
import sqlite3
from datetime import UTC, datetime

import pytest

from analizator.contracts.types import FileEntry
from analizator.plugins.standard.browsers import scan_browsers

UNIX = 1_700_000_000  # 2023-11-14T22:13:20Z
COCOA = UNIX - 978_307_200
WEBKIT_US = (UNIX + 11_644_473_600) * 1_000_000


def db(tmp_path, name, sql) -> bytes:
    p = tmp_path / name
    con = sqlite3.connect(p)
    con.executescript(sql)
    con.commit()
    con.close()
    return p.read_bytes()


class FakeFs:
    def __init__(self, files):
        self.files = files

    def read(self, path, offset, size):
        return self.files[path][offset:offset + size]


def run(files):
    errors: list[str] = []
    entries = [FileEntry(p, i, "file", len(d)) for i, (p, d) in enumerate(files.items())]
    return list(scan_browsers(FakeFs(files), entries, errors)), errors


def test_safari_chrome_firefox_visits_and_downloads(tmp_path):
    safari = db(tmp_path, "s.db", f"""
        CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT, visit_count INTEGER);
        CREATE TABLE history_visits (id INTEGER PRIMARY KEY, history_item INTEGER, visit_time REAL, title TEXT);
        INSERT INTO history_items VALUES (1, 'https://example.org/', 3);
        INSERT INTO history_visits VALUES (1, 1, {COCOA}.5, 'Example');""")
    chrome = db(tmp_path, "c.db", f"""
        CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER);
        CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, transition INTEGER);
        CREATE TABLE downloads (id INTEGER PRIMARY KEY, target_path TEXT, start_time INTEGER, end_time INTEGER,
                                total_bytes INTEGER, danger_type INTEGER, mime_type TEXT);
        CREATE TABLE downloads_url_chains (id INTEGER, chain_index INTEGER, url TEXT);
        INSERT INTO urls VALUES (7, 'https://evil.test/x', 'x', 1);
        INSERT INTO visits VALUES (1, 7, {WEBKIT_US}, 805306368);
        INSERT INTO downloads VALUES (1, '/Users/anna/Downloads/x.dmg', {WEBKIT_US}, {WEBKIT_US + 2_000_000},
                                      1234, 0, 'application/x-apple-diskimage');
        INSERT INTO downloads_url_chains VALUES (1, 1, 'https://cdn.evil.test/x.dmg');
        INSERT INTO downloads_url_chains VALUES (1, 0, 'https://evil.test/dl');""")
    firefox = db(tmp_path, "f.db", f"""
        CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER);
        CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER,
                                        visit_type INTEGER);
        INSERT INTO moz_places VALUES (1, 'https://mozilla.org/', 'Mozilla', 2);
        INSERT INTO moz_historyvisits VALUES (1, 1, {UNIX * 1_000_000}, 1);""")
    dl = plistlib.dumps({"DownloadHistory": [{
        "DownloadEntryURL": "https://example.org/a.zip", "DownloadEntryPath": "~/Downloads/a.zip",
        "DownloadEntryDateAddedKey": datetime.fromtimestamp(UNIX, UTC),
        "DownloadEntryProgressTotalToLoad": 99}]})
    arts, errors = run({
        "/Users/anna/Library/Safari/History.db": safari,
        "/Users/anna/Library/Safari/Downloads.plist": dl,
        "/Users/anna/Library/Application Support/Google/Chrome/Default/History": chrome,
        "/home/bob/.mozilla/firefox/ab12.default-release/places.sqlite": firefox,
        "/Users/anna/Documents/History": chrome,  # not a browser profile path: ignored
    })
    assert errors == []
    by = {(a.kind, a.data["browser"]): a for a in arts}
    assert set(by) == {("browser_visit", "safari"), ("browser_download", "safari"), ("browser_visit", "chrome"),
                       ("browser_download", "chrome"), ("browser_visit", "firefox")}
    sv = by[("browser_visit", "safari")]
    assert sv.timestamp_ns == UNIX * 10**9 + 500_000_000 and sv.data["url"] == "https://example.org/"
    assert sv.data["user"] == "anna" and sv.data["title"] == "Example"
    cv = by[("browser_visit", "chrome")]
    assert cv.timestamp_ns == UNIX * 10**9 and cv.data["transition"] == 0 and cv.data["profile"] == "Default"
    cd = by[("browser_download", "chrome")].data
    assert cd["urls"] == ["https://evil.test/dl", "https://cdn.evil.test/x.dmg"]
    assert cd["end_ns"] == (UNIX + 2) * 10**9 and cd["total_bytes"] == 1234
    fv = by[("browser_visit", "firefox")]
    assert fv.timestamp_ns == UNIX * 10**9 and fv.data["user"] == "bob" and fv.data["profile"] == "ab12.default-release"
    sd = by[("browser_download", "safari")]
    assert sd.timestamp_ns == UNIX * 10**9 and sd.data["urls"] == ["https://example.org/a.zip"]


def test_damaged_inputs_become_errors(tmp_path):
    bad_schema = db(tmp_path, "b.db", "CREATE TABLE other (x);")
    arts, errors = run({"/Users/a/Library/Safari/History.db": bad_schema,
                        "/root/.config/chromium/Default/History": b"not sqlite",
                        "/Users/a/Library/Safari/Downloads.plist": b"<<<"})
    assert arts == [] and len(errors) == 3


@pytest.mark.skipif(not hasattr(__import__("time"), "tzset"), reason="needs time.tzset")
def test_plist_dates_do_not_depend_on_the_examiner_time_zone(monkeypatch):
    """plistlib gives naive UTC datetimes; on a host in Europe/Warsaw they were shifted by 1 h."""
    import time
    from datetime import datetime as _datetime

    from analizator.plugins.standard.browsers import _dt

    monkeypatch.setenv("TZ", "Europe/Warsaw")
    time.tzset()
    try:
        naive = _datetime(2023, 11, 14, 22, 13, 20)  # noqa: DTZ001 - what plistlib returns
        assert _dt(naive) == 1_700_000_000 * 10**9
    finally:
        monkeypatch.undo()
        time.tzset()


@pytest.mark.parametrize(("name", "key", "item", "kind"), [
    ("History", "WebHistoryDates", {"": "https://example.test/"}, "browser_visit"),
    ("Downloads", "DownloadHistory", {"DownloadEntryPath": "/fixture"}, "browser_download"),
])
def test_large_safari_plist_uses_seeks_not_a_whole_file_copy(name, key, item, kind):
    from types import SimpleNamespace

    path = f"/Users/a/Library/Safari/{name}.plist"
    raw = plistlib.dumps({key: [item]}, fmt=plistlib.FMT_BINARY)
    # A sparse gap before the offset table moves the table and trailer past 256 MiB.
    offset = int.from_bytes(raw[-8:], "big")
    gap = 257 << 20
    tail = raw[offset:-8] + (offset + gap).to_bytes(8, "big")
    size = len(raw) + gap
    reads = []

    def read(request, pos, length):
        assert request == path and 0 <= pos <= pos + length <= size and length <= 1 << 20
        reads.append(length)
        data = bytearray(length)
        for start, part in ((0, raw[:offset]), (offset + gap, tail)):
            lo, hi = max(start, pos), min(start + len(part), pos + length)
            if hi > lo:
                data[lo - pos:hi - pos] = part[lo - start:hi - start]
        return bytes(data)

    errors = []
    hits = list(scan_browsers(SimpleNamespace(read=read), [FileEntry(path, 1, "file", size)], errors))
    assert not errors and [hit.kind for hit in hits] == [kind]
    assert sum(reads) < 1 << 20


def test_safari_plist_malformed_xml_does_not_stop_next_source():
    rows, errors = run({"/Users/a/Library/Safari/History.plist": b"<?xml version='1.0'?><plist><dict>",
                        "/Users/a/Library/Safari/Downloads.plist": plistlib.dumps({"DownloadHistory": [{}]})})
    assert len(errors) == 1 and [r.kind for r in rows] == ["browser_download"]
