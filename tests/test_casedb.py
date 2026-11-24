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
