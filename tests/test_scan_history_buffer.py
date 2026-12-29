"""Transient SQLite errors do not discard accepted file history."""
import sqlite3

import pytest

from analizator.contracts.types import FileEntry
from analizator.file_scan_history import begin, file_history
from analizator.scan_history_trace import Buffer

_SOURCE = "7" * 64
_TEST = FileEntry("/test.pdf", 2, "file", 512)


def test_trace_drain_retries_without_losing_metadata(monkeypatch):
    from analizator import scan_history_trace
    from analizator.file_scan_history import Record

    db = sqlite3.connect(":memory:")
    begin(db, run_id="attempt", source_id=_SOURCE, job_key="disk:plan",
          detectors=["signatures"], origin={})
    buffer = Buffer(db, "attempt")
    buffer.add([Record(_TEST, "pdf", "signatures", "assigned")])
    original = scan_history_trace.write

    def sqlite_busy(_db, _run_id, _rows):
        # Arrives on the writer's queue while the earlier drain is in progress.
        buffer.add([Record(_TEST, "pdf", "signatures", "checked")])
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(scan_history_trace, "write", sqlite_busy)
    with pytest.raises(sqlite3.OperationalError, match="locked"):
        buffer.drain(force=True)
    monkeypatch.setattr(scan_history_trace, "write", original)
    buffer.drain(force=True)
    db.commit()
    item, = file_history(db, source_id=_SOURCE, path=_TEST.path)
    route, = item["routes"]
    assert route["assigned_ns"] is not None
    assert route["state"] == "checked"
