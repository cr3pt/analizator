import shutil
import sqlite3

from analizator.fsbackend import InProcessFs
from analizator.preview import sqlite as psql
from analizator.preview import sqlite_browse as browse
from analizator.preview.sqlite_wal import apply_wal
from tests.test_preview import FakeFs, preview


def make_db(tmp_path, wal_rows=()):
    path = tmp_path / "m.db"
    con = sqlite3.connect(path)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA wal_autocheckpoint=0")
    con.execute('CREATE TABLE "msg ""x""" (id INTEGER PRIMARY KEY, body TEXT, raw BLOB)')
    con.execute("CREATE TABLE empty (a)")
    con.execute("CREATE TRIGGER t AFTER INSERT ON empty BEGIN DELETE FROM empty; END")
    con.execute('INSERT INTO "msg ""x""" VALUES (1, ?, ?)', ("cześć‮", b"\x00\x01"))
    con.commit()
    con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    for i, body in enumerate(wal_rows, 2):
        con.execute('INSERT INTO "msg ""x""" VALUES (?, ?, NULL)', (i, body))
        con.commit()
    db, wal = path.read_bytes(), (tmp_path / "m.db-wal").read_bytes()
    shutil.copy(path, tmp_path / "copy.db")  # keep the connection open: the WAL is not checkpointed
    con.close()
    return db, wal


def test_tables_rows_schema_and_triggers(tmp_path):
    db, _ = make_db(tmp_path)
    p = preview(db, "m.db")
    assert p.plugin == "sqlite"
    by = {b.get("title"): b for b in p.blocks}
    props = dict(map(tuple, by["SQLite database"]["items"]))
    assert props["journal mode"] == "WAL" and props["text encoding"] == "UTF-8"
    assert by["Tables"]["rows"] == [["empty", 0], ['msg "x"', 1]]
    assert [b for b in p.blocks if b["type"] == "nav"][0]["pages"] == 2
    assert any(f["kind"] == "triggers" for f in by["Findings"]["items"])
    assert "CREATE TRIGGER" in by["Schema (SQL, not executed)"]["text"]


def test_wal_applied_in_memory_and_page_choice(tmp_path):
    db, wal = make_db(tmp_path, wal_rows=("z WAL-a", "drugi"))
    res = apply_wal(db, wal, 1 << 30)
    assert res is not None and res.frames > 0
    con = sqlite3.connect(":memory:")
    con.deserialize(res.data[:18] + b"\x01\x01" + res.data[20:])
    assert con.execute('SELECT body FROM "msg ""x""" ORDER BY id').fetchall()[1:] == [("z WAL-a",), ("drugi",)]
    assert apply_wal(db, wal[:31], 1 << 30) is None
    broken = bytearray(wal)
    broken[-1] ^= 0xFF  # last frame checksum fails: the last commit is dropped
    assert apply_wal(db, bytes(broken), 1 << 30).frames < res.frames
    fs = InProcessFs(FakeFs({"/m.db": db, "/m.db-wal": wal}))
    got = fs.preview("/m.db", page=1)
    table = [b for b in got.blocks if b.get("title", "").startswith("Table:")][0]
    assert table["columns"] == ["_rowid_", "id", "body", "raw"]
    assert table["rows"][0][2] == "cześć\\u202e" and table["rows"][0][3].startswith("<2 bytes> 0001")
    assert [r[2] for r in table["rows"]] == ["cześć\\u202e", "z WAL-a", "drugi"]
    assert any(f["kind"] == "wal_applied" for b in got.blocks if b["type"] == "findings" for f in b["items"])


def test_runaway_queries_are_interrupted(tmp_path, monkeypatch):
    db, _ = make_db(tmp_path)
    monkeypatch.setattr(browse, "MAX_STEPS", 0)
    monkeypatch.setattr(browse, "STEP", 1)
    p = preview(db, "m.db")
    assert p.blocks[-1]["type"] == "error" and "interrupted" in p.blocks[-1]["message"]


def test_not_sqlite_and_garbage():
    assert psql.probe(b"SQLite format 3\x00", "x") == 95 and psql.probe(b"xx", "a.db") == 0
    p = preview(b"SQLite format 3\x00" + b"\xff" * 4000, "bad.db")
    assert p.blocks[-1]["type"] == "error"


def big_db(tmp_path, n=2500):
    path = tmp_path / "big.db"
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)")
    con.executemany("INSERT INTO t VALUES (?, ?)", [(i, f"v{i}") for i in range(1, n + 1)])
    con.commit()
    con.close()
    return path.read_bytes()


def block(p, kind, title=None):
    return [b for b in p.blocks if b["type"] == kind and (title is None or b.get("title") == title)][0]


def test_row_pages(tmp_path):
    fs = InProcessFs(FakeFs({"/big.db": big_db(tmp_path)}))
    first = fs.preview("/big.db")
    assert block(first, "cursor") == {"type": "cursor", "offset": 0, "count": 1000, "total": 2500, "more": True,
                                      "query": "", "table": "t"}
    last = fs.preview("/big.db", offset=2000)
    cur, table = block(last, "cursor"), block(last, "table", "Table: t")
    assert cur["count"] == 500 and not cur["more"] and table["rows"][0][:2] == [2001, 2001]


def test_analyst_query_is_read_only(tmp_path):
    fs = InProcessFs(FakeFs({"/big.db": big_db(tmp_path)}))
    q = fs.preview("/big.db", query="SELECT v, count(*) AS n FROM t WHERE id % 1000 = 0 GROUP BY v ORDER BY v;")
    assert block(q, "table", "Query result")["rows"] == [["v1000", 1], ["v2000", 1]]
    assert block(q, "cursor")["query"].startswith("SELECT v") and block(q, "cursor")["total"] == 2
    rec = fs.preview("/big.db", query="WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) "
                                      "SELECT x FROM c", offset=5000)
    assert block(rec, "cursor")["more"] and block(rec, "table", "Query result")["rows"][0] == [5001]
    for bad in ("DELETE FROM t", "UPDATE t SET v = 1", "ATTACH DATABASE '/tmp/x.db' AS x",
                "PRAGMA writable_schema = 1", "SELECT load_extension('/tmp/evil')", "CREATE TABLE z (a)",
                "SELECT 1; DELETE FROM t", "SELECT zeroblob(100000000)"):
        p = fs.preview("/big.db", query=bad)
        err = block(p, "error")["message"]
        assert err.startswith("query failed"), (bad, err)
        assert block(p, "cursor")["count"] == 0 and block(p, "table", "Tables")["rows"] == [["t", 2500]]


def test_query_budget_interrupts(tmp_path, monkeypatch):
    fs = InProcessFs(FakeFs({"/big.db": big_db(tmp_path, 10)}))
    monkeypatch.setattr(browse, "MAX_STEPS", 50_000)
    p = fs.preview("/big.db", query="WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) "
                                    "SELECT count(*) FROM c")
    assert "interrupted" in block(p, "error")["message"]
