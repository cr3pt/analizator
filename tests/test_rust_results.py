"""Parity of result batches and recovery after a failed cursor write."""
import sqlite3
from contextlib import closing
from itertools import product
from types import SimpleNamespace

import pytest

from analizator import native_core, timeline_index
from analizator.casedb import CaseDB
from analizator.contracts.types import Artifact
from analizator.scan_resume import Checkpoint


def test_reject_unknown_build():
    for tag in (None, "CPython-3.12-false", "CPython-3.15-true"):
        assert not native_core._results_compatible(SimpleNamespace(RESULTS_ABI=tag))


def test_macb_order_and_malformed_times():
    class Subclass(int):
        pass

    values = (None, False, 0, Subclass(3), "0", -2**63, 2**63-1, 2**63, -2**63-1)
    files = list(enumerate(product(values, repeat=4)))
    expected = list(timeline_index._python_macb(files))
    assert list(timeline_index._python_macb([(4, (0, None, 0, True))])) == [(4, 0, "M.C.")]
    if timeline_index._macb_rows:
        assert timeline_index._macb_rows(files) == expected
        with pytest.raises(ValueError):
            timeline_index._macb_rows([(4, [1, 2])])


def test_failure_between_projection_and_cursor(tmp_path):
    path = str(tmp_path / "case.db")
    scope = "source"
    hit = Artifact("scan.integrity", "file_digest_unreadable", "/a", 9,
                   dict(scan_source=scope, source_inode=2, reason="read"))
    other = Artifact("log", "message", "/b", 2**65, dict(scan_source=scope))
    with closing(CaseDB(path)) as case:
        db = case._db
        job = Checkpoint(db, "job")
        job.identify_disk_findings(scope)
        timeline_index.prepare(db, scope, "test")
        job.publish({"done": 1})
        db.execute("""CREATE TEMP TRIGGER fail_cursor BEFORE INSERT ON case_meta
                      WHEN NEW.key='job' BEGIN SELECT RAISE(ABORT,'cursor'); END""")
        job.stage(hit)
        with pytest.raises(sqlite3.IntegrityError, match="cursor"):
            job.publish({"done": 2})
        for table in ("artifacts", "tl_events", "tl_links", "scan_finding_keys"):
            assert db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 0
    with closing(CaseDB(path)) as case:
        job = Checkpoint(case._db, "job")
        assert job.state == {"done": 1}
        job.identify_disk_findings(scope)
        for lane in (1, 2):
            for art in (hit, hit, other, other):
                job.stage(art, lane=lane)
        job.publish({"done": 2}, lane=2)
        assert job.has_pending(1)
        job.publish({"done": 3}, lane=1)
        with case._db:
            case._db.execute("UPDATE scan_finding_scopes SET scope='v2:source'")
            case._db.execute("DELETE FROM scan_finding_keys")
    with closing(CaseDB(path)) as case:
        job = Checkpoint(case._db, "job")
        assert job.state == {"done": 3}
        job.identify_disk_findings(scope)
        job.stage(hit)
        job.publish()
        paths = case._db.execute("SELECT source_path FROM artifacts ORDER BY id")
        assert [row[0] for row in paths] == ["/a"] + ["/b"] * 4
        assert case._db.execute("SELECT count(*) FROM tl_events").fetchone()[0] == 5
        assert case._db.execute("SELECT count(*) FROM tl_events WHERE ns IS NULL").fetchone()[0] == 4
