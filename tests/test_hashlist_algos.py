import sqlite3

import pytest

from analizator.detect.hashlist import HashDB

H256 = "a" * 64
H1 = "b" * 40
MD5 = "c" * 32


@pytest.fixture
def rds(tmp_path):
    p = tmp_path / "rds.db"
    con = sqlite3.connect(p)
    con.execute("CREATE TABLE FILE (sha256 TEXT, sha1 TEXT, md5 TEXT)")
    con.execute("INSERT INTO FILE VALUES (?,?,?)", (H256, H1, MD5))
    con.commit()
    con.close()
    return str(p)


@pytest.fixture
def db(tmp_path):
    d = HashDB(str(tmp_path / "h.db"))
    yield d
    d.close()


def test_valid_algos_still_import(db, rds):
    stats = db.import_nsrl_sqlite("nsrl", rds, ("sha256", "md5"))
    assert (stats.added, stats.invalid) == (2, 0)
    assert db.lookup(H256) and db.lookup(MD5) and not db.lookup(H1)


@pytest.mark.parametrize("algos", [
    ("sha256; DROP TABLE FILE",), ("sha256", "nope"), ("*",), ("SHA256",), (),
])
def test_bad_algos_rejected_before_any_write(db, rds, algos):
    with pytest.raises(ValueError, match="unsupported algorithms"):
        db.import_nsrl_sqlite("nsrl", rds, algos)
    assert db.lists() == {}
    con = sqlite3.connect(rds)
    assert con.execute("SELECT count(*) FROM FILE").fetchone()[0] == 1
    con.close()


def test_distinct_hash_layout_rejects_unknown_algo(db, tmp_path):
    p = tmp_path / "d.db"
    con = sqlite3.connect(p)
    con.execute("CREATE TABLE DISTINCT_HASH (sha256 TEXT, sha1 TEXT, md5 TEXT)")
    con.commit()
    con.close()
    with pytest.raises(ValueError, match="unsupported algorithms"):
        db.import_nsrl_sqlite("n", str(p), ("sha512",))


def test_distinct_hash_columns_selected_by_name(db, tmp_path):
    """Reordered DISTINCT_HASH view: columns are picked by name, not position (TP-4)."""
    p = tmp_path / "r.db"
    con = sqlite3.connect(p)
    con.execute("CREATE TABLE FILE (sha256 TEXT, sha1 TEXT, md5 TEXT)")
    con.execute("INSERT INTO FILE VALUES (?,?,?)", (H256, H1, MD5))
    con.execute("CREATE VIEW DISTINCT_HASH AS SELECT md5, sha1, sha256 FROM FILE")
    con.commit()
    con.close()
    stats = db.import_nsrl_sqlite("nsrl", str(p))
    assert (stats.added, stats.invalid) == (3, 0)
    assert db.lookup(H256) and db.lookup(H1) and db.lookup(MD5)
    assert [m.algo for m in db.lookup(H1)] == ["sha1"]
