"""Case metadata history keeps file assignment distinct from its analysis result."""
import sqlite3

import pytest

from analizator.contracts.types import FileEntry
from analizator.file_scan_history import Record, begin, file_history, finish, write
from analizator.plugins.standard import signatures

SOURCE = "1" * 64
OTHER = "2" * 64
PATH = "/opaque/renamed.log"
ENTRY = FileEntry(PATH, 7, "file", 400, True, 123)
ORIGIN = {"evidence_id": 1, "partition": 2, "volume": 0, "snapshot": None, "shadow": 3,
          "path_key": "3" * 64}


def start(db, run, scope=SOURCE):
    begin(db, run_id=run, source_id=scope, job_key="disk:plan",
          detectors=("signatures", "evtx", "yara"), origin=ORIGIN)


def test_runs_distinguish_assignment_and_confirmation_and_scope():
    db = sqlite3.connect(":memory:")
    assert file_history(db, source_id=SOURCE, path=PATH) == []
    with db:
        start(db, "interrupted")
        write(db, "interrupted", [Record(ENTRY), Record(ENTRY, "evtx", "evtx", "assigned", "signature")])
        finish(db, "interrupted", "cancelled")
        start(db, "resumed")
        write(db, "resumed", [Record(ENTRY, "evtx", "evtx", "assigned", "signature"),
                              Record(ENTRY, detector="evtx", state="checked"),
                              Record(ENTRY, detector="yara", state="skipped", reason="file_limit")])
        finish(db, "resumed", "partial")
        start(db, "unrelated", OTHER)
        write(db, "unrelated", [Record(ENTRY, "unknown")])
        finish(db, "unrelated", "complete")
    first = file_history(db, source_id=SOURCE, path=PATH, limit=1)
    assert len(first) == 1
    row, = first
    assert row["file_type"] == "evtx" and row["run_id"] == "resumed"
    assert row["origin"] == ORIGIN and row["status"] == "partial"
    assert [r["state"] for r in row["routes"]] == ["checked", "skipped"]
    assert row["routes"][0]["assigned_ns"] is not None
    old, = file_history(db, source_id=SOURCE, path=PATH, before=row["file_id"])
    assert old["status"] == "cancelled" and old["routes"][0]["state"] == "assigned"
    assert old["routes"][0]["reason"] == "signature"
    assert len(file_history(db, source_id=OTHER, path=PATH)) == 1


def test_catalog_rolls_back_with_case_checkpoint_and_keeps_distinct_file_ids(tmp_path):
    db_path = tmp_path / "case.db"
    db = sqlite3.connect(db_path)
    with db:
        start(db, "run")
        write(db, "run", [Record(ENTRY, "evtx", "evtx", "assigned")])
    write(db, "run", [Record(ENTRY, detector="evtx", state="checked")])
    db.rollback()
    db.close()
    with sqlite3.connect(db_path) as again:
        old, = file_history(again, source_id=SOURCE, path=PATH)
        assert old["routes"][0]["state"] == "assigned"
        other = FileEntry(PATH, 8, "file", 400, True, 123)
        write(again, "run", [Record(other, "zip")])
        assert [row["file_type"] for row in file_history(again, source_id=SOURCE, path=PATH)] == ["zip", "evtx"]
        finish(again, "run", "complete")
        with pytest.raises(ValueError, match="not active"):
            write(again, "run", [Record(ENTRY, detector="evtx", state="checked")])


def test_paths_untrusted_metadata_and_route_validation():
    db = sqlite3.connect(":memory:")
    with db:
        start(db, "run")
        path = "/data\udcf8"
        e = FileEntry(path, (1 << 64) - 1, "file", 0, False)
        write(db, "run", [Record(e, "unknown", "yara", "skipped", "unallocated")])
        row, = file_history(db, source_id=SOURCE, path=path)
        assert row["inode"] == (1 << 64) - 1 and not row["allocated"] and row["path"] == path
        for bad in (Record(e, "source contents"), Record(e, "7z/raw-data"), Record(e, detector="not_selected", state="assigned"),
                    Record(e, state="assigned"), Record(e, detector="yara", state="checked", reason="raw bytes")):
            with pytest.raises(ValueError):
                write(db, "run", [bad])
        with pytest.raises(ValueError):
            file_history(db, source_id=SOURCE, path=path, limit=1001)
        with pytest.raises(ValueError):
            file_history(db, source_id=SOURCE, path="/bad\0path")


def test_history_accepts_every_canonical_signature_name():
    db = sqlite3.connect(":memory:")
    names = {signature.name for signature in signatures.SIGNATURES}
    with db:
        start(db, "run")
        for inode, name in enumerate(sorted(names), 1):
            entry = FileEntry(PATH, inode, "file", 400, True, 123)
            write(db, "run", [Record(entry, name, "signatures", "checked")])
        finish(db, "run", "complete")
    assert {row["file_type"] for row in file_history(db, source_id=SOURCE, path=PATH)} == names


def test_disk_routes_replay_in_path_order_without_blocking_writer(tmp_path):
    from contextlib import closing

    from analizator.file_scan_history import routed_files

    with closing(sqlite3.connect(tmp_path / "case.db", timeout=0.1)) as db:
        entries = [FileEntry(f"/{i:04}", i, "file", 4096) for i in range(515)]
        with db:
            start(db, "large")
            write(db, "large", (Record(e, "evtx") for e in reversed(entries)))
            queues = routed_files(db, "large", source_id=SOURCE, job_key="disk:plan", limit=1)
        stream = iter(queues["evtx"])
        assert next(stream) == entries[0]
        with db:
            write(db, "large", [Record(ENTRY, "unknown")])
        assert list(stream) == entries[1:]
        assert list(queues["evtx"]) == entries
        assert not list(queues["minidump"])
