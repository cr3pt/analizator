import hashlib
import os
import sqlite3

import pytest

from analizator.contracts.types import FileEntry
from analizator.detect import HashDB, scan_hashes

MD5_ABC = "900150983cd24fb0d6963f7d28e17f72"
SHA1_ABC = "a9993e364706816aba3e25717850c26c9cd0d89d"
SHA256_ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


@pytest.fixture
def db(tmp_path):
    d = HashDB(str(tmp_path / "hashes.db"))
    yield d
    d.close()


def test_import_lines_labels_comments_invalid(db):
    stats = db.import_lines("ioc", "bad", [
        "# comment", "", f"{MD5_ABC.upper()}  evil.exe", f"{SHA1_ABC},dropper",
        "nothex", "abcd", f"{MD5_ABC} duplicate",
    ])
    assert (stats.added, stats.invalid) == (2, 2)
    assert db.lists() == {"ioc": ("bad", 2)}
    m = db.lookup(MD5_ABC.upper())[0]
    assert (m.list, m.disposition, m.algo, m.label) == ("ioc", "bad", "md5", "evil.exe")
    assert db.lookup("0" * 32) == [] and db.lookup("zz") == []


def test_same_hash_in_two_lists_and_conflicting_disposition(db):
    db.import_lines("a", "bad", [SHA256_ABC])
    db.import_lines("b", "good", [SHA256_ABC])
    assert [(m.list, m.disposition) for m in db.lookup(SHA256_ABC)] == [("a", "bad"), ("b", "good")]
    with pytest.raises(ValueError):
        db.import_lines("a", "good", [SHA256_ABC])
    with pytest.raises(ValueError):
        db.import_lines("c", "evil", [])


def test_reimport_is_idempotent_and_persistent(tmp_path):
    p = str(tmp_path / "h.db")
    d = HashDB(p)
    assert d.import_lines("x", "info", [MD5_ABC]).added == 1
    assert d.import_lines("x", "info", [MD5_ABC]).added == 0
    d.close()
    assert HashDB(p).lists() == {"x": ("info", 1)}


def test_import_legacy_nsrl_csv(db):
    lines = [
        '"SHA-1","MD5","CRC32","FileName","FileSize","ProductCode","OpSystemCode","SpecialCode"',
        f'"{SHA1_ABC.upper()}","{MD5_ABC.upper()}","352441C2","abc.dll",3,1,"WIN",""',
    ]
    stats = db.import_csv("nsrl", "good", lines)
    assert stats.added == 2
    assert db.lookup(SHA1_ABC)[0].label == "abc.dll" and db.lookup(MD5_ABC)[0].disposition == "good"


def make_rds_v3(path, view=True):
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE FILE (sha256 VARCHAR, sha1 VARCHAR, md5 VARCHAR, crc32 VARCHAR,"
                " file_name VARCHAR, file_size INTEGER, package_id INTEGER)")
    con.execute("INSERT INTO FILE VALUES (?,?,?,?,?,?,?)",
                (SHA256_ABC.upper(), SHA1_ABC.upper(), MD5_ABC.upper(), "00", "abc", 3, 1))
    if view:
        con.execute("CREATE VIEW DISTINCT_HASH AS SELECT DISTINCT sha256, sha1, md5 FROM FILE")
    con.commit()
    con.close()


@pytest.mark.parametrize("view", [True, False])
def test_import_nsrl_rdsv3_readonly(tmp_path, db, view):
    rds = str(tmp_path / "rds.db")
    make_rds_v3(rds, view)
    before = hashlib.sha256(open(rds, "rb").read()).hexdigest()
    assert db.import_nsrl_sqlite("nsrl3", rds).added == 3
    assert hashlib.sha256(open(rds, "rb").read()).hexdigest() == before
    assert not [f for f in os.listdir(tmp_path) if f.startswith("rds.db-")]
    assert db.lookup(SHA1_ABC)[0].disposition == "good"
    assert db.import_nsrl_sqlite("nsrl3-sha256", rds, algos=("sha256",)).added == 1


class FakeFs:
    fs_type = "fake"

    def __init__(self, data):
        self.data = data

    def read(self, path, offset, size):
        if path not in self.data:
            raise FileNotFoundError(path)
        return self.data[path][offset : offset + size]


def test_scan_hashes_bad_info_good_and_noise(db):
    db.import_lines("ioc", "bad", [MD5_ABC], source="test")
    db.import_lines("nsrl", "good", [SHA256_ABC])
    db.import_lines("watch", "info", [hashlib.sha1(b"zzz").hexdigest()])
    data = {"/e.bin": b"abc", "/w.bin": b"zzz", "/big.bin": b"x" * 10, "/clean": b"other"}
    entries = [FileEntry(p, i, "file", len(v), mtime_ns=7) for i, (p, v) in enumerate(data.items())]
    entries += [FileEntry("/gone", 9, "file", 3, allocated=False), FileEntry("/miss", 10, "file", 3),
                FileEntry("/d", 11, "dir", 0)]
    errors = []
    arts = list(scan_hashes(FakeFs(data), entries, db, errors, max_size=5))
    kinds = {a.source_path: a.kind for a in arts}
    assert kinds == {"/e.bin": "ioc_hash_match", "/w.bin": "hash_list_match"}
    assert arts[0].data["severity"] == "high" and arts[0].data["sha256"] == SHA256_ABC
    assert arts[0].data["matches"] == [{"list": "ioc", "algo": "md5", "label": None}]
    assert any("/big.bin" in e and "exceeds" in e for e in errors) and any("/miss" in e for e in errors)
    with_good = list(scan_hashes(FakeFs(data), entries, db, None, 5, include_good=True))
    assert {a.kind for a in with_good if a.source_path == "/e.bin"} == {"ioc_hash_match", "known_good_hash"}


def test_list_name_with_sql_metacharacters_is_inert(db):
    db.import_lines("x'; DROP TABLE entries;--", "bad", [MD5_ABC])
    assert db.lookup(MD5_ABC)[0].list == "x'; DROP TABLE entries;--"

@pytest.mark.parametrize("chunks", [(b"abc",), (b"abcde", b"extra"), (b"", b"abcde")])
def test_short_or_overlong_stream_cannot_match_reference_prefix(db, chunks):
    class StreamFs(FakeFs):
        def stream_chunks(self, _path, _size, _chunk):
            yield from chunks

    db.import_lines("nsrl", "good", [SHA256_ABC])
    entry = FileEntry("/test.bin", 1, "file", 5)
    errors = []
    assert list(scan_hashes(StreamFs({}), [entry], db, errors, include_good=True)) == []
    assert len(errors) == 1 and errors[0].startswith("/test.bin:")
