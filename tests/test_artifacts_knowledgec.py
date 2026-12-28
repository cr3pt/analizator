# FILE: tests/test_artifacts_knowledgec.py
import sqlite3

from analizator.contracts.types import FileEntry
from analizator.plugins.standard.macos_knowledgec import scan_knowledgec
from analizator.timeutil import from_cocoa

SYS = "/private/var/db/CoreDuet/Knowledge/knowledgeC.db"
USR = "/Users/anna/Library/Application Support/Knowledge/knowledgeC.db"


def db(tmp_path, sql):
    p = tmp_path / "k.db"
    con = sqlite3.connect(p)
    con.executescript(sql)
    con.commit()
    con.close()
    data = p.read_bytes()
    p.unlink()
    return data


class FakeFs:
    def __init__(self, files):
        self.files = files

    def read(self, path, offset, size):
        return self.files[path][offset : offset + size]


def run(files):
    entries = [FileEntry(p, i, "file", len(b)) for i, (p, b) in enumerate(files.items())]
    errors: list[str] = []
    return list(scan_knowledgec(FakeFs(files), entries, errors)), errors


SCHEMA = """CREATE TABLE ZSOURCE (Z_PK INTEGER PRIMARY KEY, ZBUNDLEID TEXT);
CREATE TABLE ZOBJECT (Z_PK INTEGER PRIMARY KEY, ZSTREAMNAME TEXT, ZVALUESTRING TEXT, ZVALUEINTEGER INT,
  ZSTARTDATE REAL, ZENDDATE REAL, ZSECONDSFROMGMT INT, ZSOURCE INT);
INSERT INTO ZSOURCE VALUES (1, 'com.apple.Safari');
INSERT INTO ZOBJECT VALUES (1, '/app/inFocus', 'com.evil.app', NULL, 700000100, 700000160, 3600, NULL);
INSERT INTO ZOBJECT VALUES (2, '/display/isBacklit', NULL, 1, 700000000, 700000500, 3600, NULL);
INSERT INTO ZOBJECT VALUES (3, '/safari/history', 'https://x.example', NULL, 1e12, NULL, 0, 1);
"""


def test_events_times_and_sources(tmp_path):
    arts, errors = run({SYS: db(tmp_path, SCHEMA), USR: db(tmp_path, "CREATE TABLE other (x);"),
                        "/Users/b/Library/Application Support/Knowledge/knowledgeC.db": b"junk"})
    assert len(errors) == 2 and "unknown schema" in errors[0] + errors[1]
    by = {a.data["stream"]: a for a in arts}
    focus = by["/app/inFocus"]
    assert focus.timestamp_ns == from_cocoa(700000100) and focus.data["duration_s"] == 60
    assert focus.data["value"] == "com.evil.app" and focus.data["seconds_from_gmt"] == 3600
    assert by["/display/isBacklit"].data["value_int"] == 1 and focus.data["scope"] == "system"
    web = by["/safari/history"]
    assert web.timestamp_ns is None and web.data["source_bundle"] == "com.apple.Safari"
    assert [a.data["stream"] for a in arts] == ["/display/isBacklit", "/app/inFocus", "/safari/history"]
