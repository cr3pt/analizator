# FILE: tests/test_preview_mysql.py
"""MySQL / MariaDB preview (T-061) on data written by real servers: MySQL 8.0.46 and MariaDB
10.11.14 ran scripts/mysql_fixture/fixture.sql (tests/data/mysql/*.tar.gz)."""
import random
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

from analizator.contracts.types import FileEntry
from analizator.fsbackend import InProcessFs
from analizator.preview import mysql
from analizator.preview.innodb_types import decode
from analizator.preview.mysql_json import to_text
from analizator.preview.mysql_schema import Column

DATA = Path(__file__).parent / "data" / "mysql"


def unpack(name):
    out = {}
    with tarfile.open(DATA / f"{name}.tar.gz") as tar:
        for m in tar.getmembers():
            if m.isfile():
                out["/" + m.name] = tar.extractfile(m).read()
    return out


class DirFs:
    fs_type = "fake"

    def __init__(self, files):
        self.files = files

    def stat(self, path):
        return FileEntry(path, 1, "file" if path in self.files else "dir", len(self.files.get(path, b"")), True)

    def read(self, path, offset, size):
        return self.files[path][offset:offset + size]

    def walk(self, path="/"):
        for p, b in self.files.items():
            if p.startswith(path.rstrip("/") + "/"):
                yield FileEntry(p, 1, "file", len(b), True)


@pytest.fixture(scope="module")
def my8():
    return InProcessFs(DirFs(unpack("mysql8")))


@pytest.fixture(scope="module")
def maria():
    return InProcessFs(DirFs(unpack("mariadb")))


def block(p, title):
    return [b for b in p.blocks if b.get("title") == title][0]


def query(fs, path, sql):
    return block(fs.preview(path, query=sql), "Query result")["rows"]


def props(p):
    return dict(map(tuple, [b for b in p.blocks if b["type"] == "properties"][0]["items"]))


def tables(p):
    return dict(map(tuple, block(p, "Tables")["rows"]))


def kinds(p):
    return {f["kind"]: f["detail"] for f in block(p, "Findings")["items"]}


USERS = "SELECT id, login, email, balance, score, ratio, small, big, neg, born, created, seen, t, y, role, flags, " \
        "code, bits, length(bio), hex(avatar), meta FROM users ORDER BY id"
ALICE = [1, "alice", "alice@example.com", "1234.56", 3.5, 0.25, -5, "18446744073709551615", -8000000, "1990-05-17",
         "2024-01-02 03:04:05.678", "2024-06-01 12:00:00", "-12:34:56", 2024, "admin", "a,c", "AB12", 682, 17,
         "00010203"]
BOB = [2, "bob", None, "-0.99", None, None, 127, 0, 0, None, None, None, None, None, "user", "", "X", None, 20000, ""]
CAROL = [3, "carol", "carol@new.example", "0.00", 1e100, -1.5, -128, 42, 8388607, "2000-02-29",
         "1999-12-31 23:59:59.999", "1970-01-02 00:00:00", "838:59:59", 1901, "guest", "b", "", 1, 5, "AB" * 100]


def test_mysql8_users_all_types_from_sdi(my8):
    p = my8.preview("/shop/users.ibd")
    assert p.plugin == "mysql"
    assert props(p)["table definition"] == "SDI (in the tablespace)"
    rows = query(my8, "/shop/users.ibd", USERS)
    assert [r[:20] for r in rows] == [ALICE, BOB, CAROL]
    assert [r[20] for r in rows] == ['{"k": [1, 2, "x"]}', None, "null"]  # MySQL binary JSON
    bio = query(my8, "/shop/users.ibd", "SELECT bio FROM users WHERE id = 1 UNION ALL "
                                       "SELECT count(*) FROM users WHERE bio = replace(hex(zeroblob(2000)), '00', "
                                       "'long text ')")
    assert bio == [["Zażółć gęślą jaźń"], [1]]  # 20000-byte off-page TEXT read whole
    gone = query(my8, "/shop/users.ibd", 'SELECT id, login, email, bio, _source FROM "users [deleted]"')
    assert gone == [[4, "mallory", "m@evil.test", "to be deleted", "page free list"]]
    assert "deleted_rows" in kinds(p)
    schema = block(p, "MySQL schema (reconstructed, not executed)")["text"]
    assert "`meta` json" in schema and "enum('admin','user','guest')" in schema


def test_mariadb_users_from_frm(maria):
    p = maria.preview("/shop/users.ibd")
    assert props(p)["table definition"] == ".frm next to the file"
    rows = query(maria, "/shop/users.ibd", USERS)
    assert [r[:20] for r in rows] == [ALICE, BOB, CAROL]
    assert [r[20] for r in rows] == ['{"k": [1, 2, "x"]}', None, "null"]  # JSON = LONGTEXT in MariaDB
    schema = block(p, "MySQL schema (reconstructed, not executed)")["text"]
    assert "created by server version 10.11.14" in schema and "`created` datetime(3)" in schema


def test_large_off_page_values(my8, maria):
    want = ",".join(map(str, range(50000)))  # 289 KB: MySQL 8 LOB index pages, MariaDB BLOB page chain
    for fs in (my8, maria):
        p = fs.preview("/shop/docs.ibd")
        assert "value_incomplete" not in kinds(p)
        got = query(fs, "/shop/docs.ibd", "SELECT length(body), substr(body, 1, 20), substr(body, 140000, 30), "
                                          "substr(body, -20) FROM docs")
        assert got == [[len(want), want[:20], want[139999:140029], want[-20:]]]


def test_without_definition_explains(maria):
    files = dict(maria._fs.files)
    del files["/shop/users.frm"]
    p = InProcessFs(DirFs(files)).preview("/shop/users.ibd")
    assert "no_definition" in kinds(p) and tables(p) == {}


def test_row_formats_and_hidden_row_id(my8, maria):
    for fs in (my8, maria):
        assert query(fs, "/shop/legacy.ibd", "SELECT * FROM legacy")[0][:3] == [1, "one", "first"]  # REDUNDANT
        assert query(fs, "/shop/legacy.ibd", "SELECT name, note FROM legacy WHERE id > 1") == [
            [None, "second"], ["three", None]]
        assert query(fs, "/shop/compact.ibd", "SELECT id, name FROM compact") == [[1, "ąę"], [2, "x"]]
        rows = query(fs, "/shop/nopk.ibd", "SELECT a, b, length(DB_ROW_ID) FROM nopk")
        assert rows == [["x", 1, 12], ["y", 2, 12]]


def test_deleted_rows_and_page_splits(my8, maria):
    live = query(my8, "/shop/events.ibd", "SELECT count(*), sum(id BETWEEN 1000 AND 2500), sum(id % 97 = 0 "
                                          "AND id < 1000) FROM events")
    assert live == [[1489, 0, 0]]
    gone = query(my8, "/shop/events.ibd", 'SELECT count(*), count(DISTINCT id), sum(id BETWEEN 1000 AND 2500), '
                                          'group_concat(DISTINCT _source), sum(payload LIKE \'payload %\'), '
                                          '(SELECT count(*) FROM events e WHERE e.id = d.id) FROM "events [deleted]" d')
    total, distinct, in_range, sources, payloads, also_live = gone[0]
    assert total == distinct == payloads and in_range > 1450 and also_live == 0  # page-split copies dropped
    assert set(sources.split(",")) == {"page free list", "freed page"}
    assert query(my8, "/shop/events.ibd", 'SELECT count(*) FROM "events [deleted]" WHERE id IN (97, 194, 970)') == [[3]]
    p = maria.preview("/shop/events.ibd")
    assert "records_scrubbed" in kinds(p)  # MariaDB zero-fills purged records


def test_instant_add_and_drop_column(my8, maria):
    rows = query(my8, "/shop/evolve.ibd", 'SELECT id, a, c, "b (dropped v2)" FROM evolve ORDER BY id')
    assert rows == [[1, "old", "dflt", 10], [2, "new", "cc", 20], [3, "newer", "x", None]]
    rows = query(maria, "/shop/evolve.ibd", "SELECT id, a, c, dropped_1 FROM evolve ORDER BY id")
    assert [r[:3] for r in rows] == [[1, "old", "dflt"], [2, "new", "cc"], [3, "newer", "x"]]
    assert [r[3] for r in rows][2] is None and "8000000a" in rows[0][3]  # INT 10, type lost on DROP


def test_myisam_static_and_dynamic(my8, maria):
    for fs in (my8, maria):  # MariaDB: .frm, MySQL 8: mi_<id>.sdi
        assert query(fs, "/shop/mi.MYD", "SELECT * FROM mi") == [[1, "a", "alpha"], [3, "c", "gamma"]]
        assert "deleted_blocks" in kinds(fs.preview("/shop/mi.MYD"))
        assert query(fs, "/shop/mif.MYD", "SELECT * FROM mif") == [[1, "aa", "first note"], [3, "cc", None]]
        gone = query(fs, "/shop/mif.MYD", 'SELECT id, code, note, _source FROM "mif [deleted]"')
        assert gone == [[None, None, "second note", "deleted (static row)"]]  # start overwritten by the link


def test_definition_files(my8, maria):
    p = maria.preview("/shop/users.frm")
    assert p.plugin == "mysql"
    cols = block(p, "Columns")["rows"]
    assert cols[0][:3] == ["id", "int", "NO"] and cols[14][1].startswith("enum('admin','user','guest')")
    s = my8.preview("/shop/mi_367.sdi")
    assert [r[:2] for r in block(s, "Columns")["rows"]] == [["id", "int"], ["name", "varchar(20)"], ["note", "text"]]


def test_probe():
    assert mysql.probe(b"\xfe\x01" + bytes(62), "t.frm") == 95
    assert mysql.probe(b"{\n \"dd_object_type\": \"Table\"", "t_12.sdi") == 95
    assert mysql.probe(b"anything", "t.MYD") == 80 and mysql.probe(b"anything", "t.txt") == 0


def test_json_binary_and_value_edges():
    assert to_text(bytes.fromhex("00 0100 0c00 0b00 0100 05 0100 61".replace(" ", ""))) == '{"a": 1}'
    arr = bytes([2]) + bytes.fromhex("0300 1000 040100 0c0d00 040200".replace(" ", "")) + b"\x02hi"
    assert to_text(arr) == '[true, "hi", false]'
    assert to_text(b"\x0c\x80") == "0x0c80"  # bad length: hex, no exception
    dec = Column("d", "decimal", length=14, scale=4)
    assert decode(dec, bytes.fromhex("810DFB38D204D2")) == "1234567890.1234"  # MySQL decimal2bin example
    assert decode(dec, bytes.fromhex("7EF204C72DFB2D")) == "-1234567890.1234"
    t3 = Column("t", "time", scale=3)
    assert decode(t3, bytes.fromhex("7ffffe") + (0x10000 - 5000).to_bytes(2, "big")) == "-00:00:01.500"
    assert decode(Column("e", "enum", elements=("x",)), b"\x05") == 5  # out of range index kept as number


def test_hostile_tablespaces_do_not_crash(my8):
    rnd = random.Random(60)
    for name in ("/shop/users.ibd", "/shop/events.ibd", "/shop/evolve.ibd"):
        good = my8._fs.files[name]
        for _ in range(25):
            data = bytearray(good)
            for _ in range(rnd.randint(1, 200)):
                data[rnd.randrange(len(data))] = rnd.randrange(256)
            p = InProcessFs(DirFs({"/shop/x.ibd": bytes(data)})).preview("/shop/x.ibd")
            msgs = [b.get("message", "") for b in p.blocks if b["type"] == "error"]
            assert not any(m.startswith("preview failed") for m in msgs), msgs


@pytest.mark.integration
@pytest.mark.skipif(shutil.which("mke2fs") is None, reason="e2fsprogs not installed")
def test_preview_in_sandboxed_worker(tmp_path):
    pytest.importorskip("pytsk3")
    from analizator.contracts.types import Partition
    from analizator.fsbackend import WorkerFs
    from analizator.isolated import open_evidence

    tree = tmp_path / "tree"
    with tarfile.open(DATA / "mariadb.tar.gz") as tar:
        tar.extractall(tree / "maria", filter="data")
    with tarfile.open(DATA / "mysql8.tar.gz") as tar:
        tar.extractall(tree / "my8", filter="data")
    img = tmp_path / "fs.img"
    subprocess.run(["mke2fs", "-q", "-t", "ext4", "-F", "-d", str(tree), str(img), "16M"],
                   check=True, capture_output=True)
    ev = open_evidence(str(img))
    fs = WorkerFs(ev, Partition(0, 0, ev.info().size, "none", ""))
    assert query(fs, "/maria/shop/users.ibd", "SELECT login FROM users ORDER BY id") == [["alice"], ["bob"], ["carol"]]
    assert query(fs, "/my8/shop/mi.MYD", "SELECT note FROM mi") == [["alpha"], ["gamma"]]  # .sdi found by walk
