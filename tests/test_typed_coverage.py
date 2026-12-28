"""Adversarial cases: a name, a match count and a process start are not proof."""
import gzip
import io
import sqlite3
import tarfile
import zipfile
import zlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from analizator.contracts.types import FileEntry
from analizator.file_scan_history import Record, begin, routed_files, write
from analizator.plugins.standard import browsers, windows_evtx
from analizator.plugins.standard.signatures import check, identify
from analizator.scan_history_trace import Trace, unpack
from analizator.worker.tasks.fs_scan import scan_artifacts


def test_archive_header_controls_detected_format_even_when_renamed():
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        tar.addfile(tarfile.TarInfo("doc"))
    header = raw.getvalue()[:512]
    assert check("/bad.jpg", header).detected == "tar"
    damaged = b"Z" + header[1:]
    assert identify(damaged) is None
    content = bytes(32)
    arj = b"\x60\xea\x20\x00" + content + zlib.crc32(content).to_bytes(4, "little")
    assert check("/archive.pdf", arj).detected == "arj"
    assert identify(arj[:4]) is None
    assert identify(b"PK\x05\x06") is None
    out = io.BytesIO()
    with zipfile.ZipFile(out, mode="w"):
        pass
    assert check("/renamed.png", out.getvalue()).detected == "zip"


def test_named_and_renamed_evtx_report_checked_even_without_events():
    import struct

    header = bytearray(4096)
    header[:8] = b"ElfFile\0"
    struct.pack_into("<I4H", header, 32, 128, 1, 3, 4096, 0)
    e1, e2 = (FileEntry(path, inode, "file", len(header))
              for inode, path in enumerate(("/Security.evtx", "/other.bin"), 1))
    records = []
    trace = Trace(lambda d: records.extend(unpack(d, frozenset({"evtx"}))))
    errors = []
    assert not list(windows_evtx.scan_evtx(SimpleNamespace(read=lambda _, o, n: header[o:o + n]),
                                          [e1, e2], errors, classified=True, trace=trace))
    trace.flush()
    assert not errors
    assert {(r.entry.path, r.state) for r in records} == {
        ("/Security.evtx", "assigned"), ("/other.bin", "assigned"),
        ("/Security.evtx", "checked"), ("/other.bin", "checked"),
    }


def test_empty_browser_schema_is_checked_and_generic_sqlite_is_skipped():
    parent = "/home/a/.mozilla/firefox/profile/"
    files = {}
    for filename, sql in (("places.sqlite", "CREATE TABLE moz_places(id,url); "
                                            "CREATE TABLE moz_historyvisits(place_id,visit_date);"),
                          ("state.db", "CREATE TABLE settings(name,value)")):
        con = sqlite3.connect(":memory:")
        con.executescript(sql)
        files[parent + filename] = con.serialize()
        con.close()
    entries = [FileEntry(name, n, "file", len(data)) for n, (name, data) in enumerate(files.items(), 1)]
    records = []
    trace = Trace(lambda d: records.extend(unpack(d, frozenset({"browsers"}))))
    fs = SimpleNamespace(read=lambda p, o, n: files[p][o:o + n])
    errors = []
    assert not list(browsers.scan_browsers(fs, entries, errors, trace=trace, classified=True))
    trace.flush()
    assert not errors
    assert {(r.entry.path, r.state) for r in records if r.state != "assigned"} == {
        (parent + "places.sqlite", "checked"), (parent + "state.db", "skipped"),
    }


def test_server_receives_persisted_queue_and_tracks_success_and_unsupported(tmp_path: Path):
    nginx = b'192.0.2.1 - - [28/Dec/2026:09:15:01 +0100] "GET /home HTTP/1.1" 200 10\n'
    good = FileEntry("/var/log/nginx/access.log", 1, "file", len(gzip.compress(nginx)))
    bad = FileEntry("/var/log/nginx/error.log", 2, "file", 12)
    binlog = FileEntry("/backup/not-a-mysql-name.jpg", 3, "file", 1024)
    unrelated = FileEntry("/my-notes.log", 4, "file", 256)
    contents = {good.path: gzip.compress(nginx), bad.path: b"bad log text"}
    with sqlite3.connect(tmp_path / "case.db") as db:
        begin(db, run_id="run", source_id="a"*64, job_key="scope", detectors=("nginx", "mysql"), origin={})
        write(db, "run", [Record(good, "gzip"), Record(bad, "unknown"), Record(binlog, "mysql-binlog"),
                          Record(unrelated, "unknown")])
        queues = routed_files(db, "run", source_id="a"*64, job_key="scope", server_stages=("nginx", "mysql"))
    assert queues is not None
    assert queues["nginx"] == (good, bad)
    assert queues["mysql"] == (binlog,)
    records = []
    trace = Trace(lambda d: records.extend(unpack(d, frozenset({"nginx"}))))
    fs = SimpleNamespace(read=lambda p, o, n: contents[p][o:o + n],
                         walk=lambda: pytest.fail("classified parser opened another full walk"))
    errors = []
    arts = list(scan_artifacts(fs, {"detectors": ["nginx"], "scan_no_precount": True},
                               errors, catalog_entries=lambda: iter(queues["nginx"]), trace=trace))
    assert [a.source_path for a in arts] == [good.path]
    states = {(r.entry.path, r.state, r.reason) for r in records}
    assert (good.path, "checked", "records_parsed") in states
    assert not any(r.entry.path == bad.path and r.state == "checked" for r in records)


@pytest.mark.parametrize("tail", [b"", bytes(65536)])
def test_evtx_declared_missing_chunk_is_not_checked(tail):
    import struct

    header = bytearray(4096)
    header[:8] = b"ElfFile\0"
    struct.pack_into("<I4H", header, 32, 128, 1, 3, 4096, 1)
    data = bytes(header) + tail
    entry = FileEntry("/Security.evtx", 1, "file", len(data))
    records = []
    trace = Trace(lambda d: records.extend(unpack(d, frozenset({"evtx"}))))
    errors = []
    assert not list(windows_evtx.scan_evtx(SimpleNamespace(read=lambda _, o, n: data[o:o + n]),
                                          [entry], errors, trace=trace))
    trace.flush()
    assert len(errors) == 1 and "declared chunks missing" in errors[0]
    assert [r.state for r in records] == ["assigned", "failed"]



def test_new_supplement_does_not_reuse_older_header_policy():
    from analizator.file_scan_history import freeze_classification, latest_classification

    with sqlite3.connect(":memory:") as db:
        source = "b" * 64
        begin(db, run_id="old", source_id=source, job_key="scope", detectors=("signatures",), origin={})
        db.execute("INSERT INTO file_history_classifications VALUES (?,1)", ("old",))
        assert latest_classification(db, source) is None
        begin(db, run_id="new", source_id=source, job_key="scope", detectors=("signatures",), origin={})
        freeze_classification(db, "new")
        assert latest_classification(db, source) == "new"
