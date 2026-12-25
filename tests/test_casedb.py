import sqlite3

import pytest

from analizator.casedb import MIGRATIONS, CaseDB
from analizator.contracts.types import Artifact, ImageInfo
from analizator.hashing import hash_chunks


@pytest.fixture
def db(tmp_path):
    d = CaseDB(str(tmp_path / "case.db"))
    yield d
    d.close()


def test_schema_version_and_reopen(tmp_path):
    p = str(tmp_path / "c.db")
    d = CaseDB(p)
    d.set_meta("name", "case-1")
    assert d.schema_version() == len(MIGRATIONS)
    d.close()
    d2 = CaseDB(p)
    assert d2.get_meta("name") == "case-1" and d2.get_meta("x") is None
    d2.close()


def test_newer_schema_rejected(tmp_path):
    p = str(tmp_path / "c.db")
    con = sqlite3.connect(p)
    con.execute("PRAGMA user_version = 99")
    con.commit()
    con.close()
    with pytest.raises(ValueError):
        CaseDB(p)


def test_evidence_with_digests(db):
    eid = db.add_evidence(ImageInfo("/e/a.dd", 3, "raw"), hash_chunks([b"abc"]))
    row = db.list_evidence()[0]
    assert row["id"] == eid and row["md5"] == "900150983cd24fb0d6963f7d28e17f72"


def test_notes_and_tags(db):
    db.add_note("file", "/a", "suspicious", "analyst")
    assert db.notes_for("file", "/a")[0]["body"] == "suspicious"
    db.tag("file", "/a", "malware")
    db.tag("file", "/a", "malware")
    db.tag("file", "/a", "persistence")
    assert db.tags_for("file", "/a") == ["malware", "persistence"]
    db.untag("file", "/a", "malware")
    assert db.tags_for("file", "/a") == ["persistence"]


def test_bookmark_requires_evidence(db):
    with pytest.raises(sqlite3.IntegrityError):
        db.add_bookmark(999, "/x")
    eid = db.add_evidence(ImageInfo("/e", 1, "raw"))
    db.add_bookmark(eid, "/x", "look here")
    assert db.list_bookmarks()[0]["comment"] == "look here"


def test_artifacts_roundtrip_and_filter(db):
    db.add_artifact(Artifact("m", "plist", "/a", 20, {"k": "v"}, ("T1543.001",)))
    db.add_artifact(Artifact("m", "tcc", "/b", 10))
    assert [a["kind"] for a in db.artifacts()] == ["tcc", "plist"]
    got = db.artifacts("plist")[0]
    assert got["data"] == {"k": "v"} and got["attack"] == ["T1543.001"]


def test_sql_injection_is_inert(db):
    db.add_note("file", "x'; DROP TABLE notes;--", "b", "a")
    assert len(db.notes_for("file", "x'; DROP TABLE notes;--")) == 1


def test_failed_upgrade_leaves_old_case_retryable(tmp_path, monkeypatch):
    path = str(tmp_path / "old.db")
    with monkeypatch.context() as patch:
        patch.setattr("analizator.casedb.MIGRATIONS", MIGRATIONS[:1])
        old = CaseDB(path)
        old.set_meta("name", "original")
        old.close()

    with monkeypatch.context() as patch:
        patch.setattr("analizator.casedb.MIGRATIONS", [*MIGRATIONS, """
            CREATE TABLE unfinished (id INTEGER);
            INSERT INTO case_meta VALUES ('name', 'duplicate');
        """])
        with pytest.raises(sqlite3.IntegrityError):
            CaseDB(path)

    conn = sqlite3.connect(path)
    try:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 1
        assert conn.execute("SELECT name FROM sqlite_master WHERE name IN ('llm_answers', 'unfinished')").fetchall() == []
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    finally:
        conn.close()
    upgraded = CaseDB(path)
    try:
        assert upgraded.schema_version() == len(MIGRATIONS)
        assert upgraded.get_meta("name") == "original"
    finally:
        upgraded.close()


def test_interrupted_creation_can_restart(tmp_path, monkeypatch):
    path = str(tmp_path / "new.db")
    with monkeypatch.context() as patch:
        patch.setattr("analizator.casedb.MIGRATIONS", [MIGRATIONS[0] + " CREATE TABLE artifacts (bad INTEGER);"])
        with pytest.raises(sqlite3.OperationalError, match="already exists"):
            CaseDB(path)
    db = CaseDB(path)
    try:
        assert db.schema_version() == len(MIGRATIONS)
    finally:
        db.close()


def test_concurrent_upgrade_rechecks_version(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    path = str(tmp_path / "concurrent.db")
    barrier = Barrier(2)
    original = CaseDB.schema_version

    def version(db):
        result = original(db)
        if result == 0 and not db._db.in_transaction:
            barrier.wait(timeout=5)
        return result

    def open_case():
        db = CaseDB(path)
        try:
            return db.schema_version()
        finally:
            db.close()

    monkeypatch.setattr(CaseDB, "schema_version", version)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = pool.submit(open_case), pool.submit(open_case)
        assert first.result() == second.result() == len(MIGRATIONS)


def test_current_schema_does_not_require_writer_lock(db):
    path = db._db.execute("PRAGMA database_list").fetchone()[2]
    db._db.execute("BEGIN IMMEDIATE")
    try:
        reader = CaseDB(path)
        reader.close()
    finally:
        db._db.rollback()


def test_negative_schema_version_refused(tmp_path):
    path = str(tmp_path / "invalid.db")
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA user_version = -1")
    conn.close()
    with pytest.raises(ValueError, match="invalid case db schema"):
        CaseDB(path)


def test_evtx_clock_annotation_does_not_duplicate_a_located_record(db):
    from analizator.contracts.types import Artifact

    data = {"scan_source": "one image", "source_inode": 3, "record_offset": 512, "recovered": False}
    a = db.add_artifact(Artifact("windows.evtx", "evtx_event", "System.evtx", 100, data))
    db.add_artifact(Artifact("windows.evtx", "evtx_event", "System.evtx", 100, {
        **data, "timestamp_basis": "evtx_record_header",
    }))
    other = db.add_artifact(Artifact("windows.evtx", "evtx_event", "System.evtx", 100, {
        **data, "timestamp_basis": "evtx_record_header", "scan_source": "different image",
    }))
    assert [r["id"] for r in db.iter_evtx()] == [a, other]
    assert len(db.artifacts("evtx_event")) == 3
