"""Regression cases for former scan cutoffs, independent of previews and reports."""
import sqlite3
import struct
from contextlib import closing
from types import SimpleNamespace

import pytest
from macho_build import fat, thin

from analizator.artifacts.ntfs_index import Entry
from analizator.contracts.types import Artifact, FileEntry
from analizator.detect import macho
from analizator.plugins.standard import (
    binary_ids,
    macos_btm,
    macos_knowledgec,
    macos_notes,
    ntfs_indexes,
    signatures,
    windows_activity,
    windows_pagefile,
)


def test_ntfs_decodes_the_entry_after_200k():
    items = [Entry(b"first", b"")] * 200_000 + [Entry(b"last", b"")]
    events = ntfs_indexes._decoded(items, lambda k, d: k, "test", [])
    assert next(value for _, value in events if value == b"last") == b"last"


def test_pagefile_retains_infrequent_values_and_all_pe_headers():
    pf = windows_pagefile
    page = bytearray(pf.PAGE)
    page[:2] = b"MZ"
    struct.pack_into("<I", page, 0x3c, 128)
    page[128:132] = bytes.fromhex("50450000")
    stats = pf.analyze(lambda off, n: bytes(page) * (n // pf.PAGE), pf.PAGE * 5001)
    assert len(stats.pe) == 5001
    for i in range(50_001):
        stats.add("url", f"https://example.test/{i}", i)
    stats.add("url", "https://example.test/50000", 80000)
    rows = pf.artifacts("/pagefile.sys", stats)
    assert next(rows).data["unique"]["url"] == 50_001
    urls = (a for a in rows if a.kind == "pagefile_url")
    first = next(urls)
    assert first.data["first_offset"] == 50000 and first.data["count"] == 2
    assert sum(1 for _ in urls) == 50_000


def test_amcache_links_after_200k_and_marks_ambiguity(monkeypatch):
    def inventory(src, system):
        if system:
            for path in ("0", "200000"):
                yield Artifact("test", "shimcache", src.name, data={"path": path})
        else:
            for i in range(200_001):
                yield Artifact("test", "amcache", src.name, data={"path": str(i), "key_offset": i})
            yield Artifact("test", "amcache", src.name, data={"path": "0", "key_offset": 1})

    monkeypatch.setattr(windows_activity, "inventory", inventory)
    entries = [FileEntry("/Amcache.hve", 1, "file", 4096), FileEntry("/SYSTEM", 2, "file", 4096)]
    errors = []
    hits = [a for a in windows_activity.scan_activity(None, entries, errors) if a.kind == "shimcache"]
    assert not errors
    assert hits[0].data["amcache_ambiguous"] is True
    assert hits[1].data["amcache_key_offset"] == 200000


def test_shimcache_uses_record_extent_and_rejects_bad_tail():
    record = b"10ts" + bytes(4) + struct.pack("<I", 14) + bytes(14)
    data = struct.pack("<I", 4) + record * 200_001
    assert sum(1 for _ in windows_activity.shimcache(data)) == 200_001
    with pytest.raises(ValueError):
        list(windows_activity.shimcache(data[:29]))


@pytest.mark.parametrize("count", [17, 52])
def test_fat_table_bounds_and_java_disambiguation(count):
    raw = fat(*([thin(None)] * count))
    fs = SimpleNamespace(read=lambda path, pos, n: raw[pos:pos+n])
    entry = FileEntry("/fat", 1, "file", len(raw))
    assert signatures.identify(raw[:512]).name == "macho-fat"
    assert len(macho.parse(lambda pos, n: raw[pos:pos+n], len(raw))) == count
    assert len(list(binary_ids._fat_slices(fs, entry, raw[:4096]))) == count
    with pytest.raises(macho.MachOError):
        macho.fat_slices(lambda pos, n: raw[pos:pos+n], 8)
    broken = bytearray(raw)
    broken[36:40] = broken[16:20]
    with pytest.raises(macho.MachOError, match="overlapping"):
        macho.parse(lambda pos, n: bytes(broken[pos:pos+n]), len(raw))


def test_background_items_and_recent_files_past_2000(monkeypatch):
    root = [{"executablePath": f"/test/{i}", "identifier": str(i)} for i in range(2001)]
    assert len(macos_btm.btm_items(root)) == 2001
    monkeypatch.setattr(macos_btm, "_target", lambda n: {"path": n["executablePath"]})
    items = macos_btm._sfl_artifacts("/fixture", "user", "list", None, root)
    assert max(a.data["order"] for a in items) == 2000


def test_sqlite_activity_and_notes_have_no_query_cutoff():
    with closing(sqlite3.connect(":memory:")) as con:
        con.row_factory = sqlite3.Row
        con.executescript("""
            CREATE TABLE ZOBJECT(ZSTREAMNAME, ZSTARTDATE);
            CREATE TABLE ZICCLOUDSYNCINGOBJECT(Z_PK, ZTITLE, ZNOTEDATA);
            CREATE TABLE ZICNOTEDATA(Z_PK, ZDATA);
        """)
        statements = []
        con.set_trace_callback(statements.append)
        list(macos_knowledgec.rows(con, "/knowledgeC.db"))
        list(macos_notes.rows(con, "/NoteStore.sqlite", "test"))
        queries = [q for q in statements if q.startswith("SELECT ")]
        assert len(queries) == 2 and all("LIMIT" not in q.upper() for q in queries)
