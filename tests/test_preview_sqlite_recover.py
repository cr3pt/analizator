import random
import re
import shutil
import sqlite3

from analizator.fsbackend import InProcessFs
from analizator.preview import sqlite_records as R
from analizator.preview.sqlite_recover import TableInfo, recover
from tests.test_preview import FakeFs, preview

DELETED = {i for i in range(1, 400) if i % 7 == 0 or i > 300}


def make(tmp_path, secure=False):
    path = tmp_path / "d.db"
    con = sqlite3.connect(path)
    con.execute(f"PRAGMA secure_delete={'ON' if secure else 'OFF'}")
    con.execute("CREATE TABLE msg (id INTEGER PRIMARY KEY, sender TEXT, body TEXT, ts REAL)")
    con.execute("CREATE TABLE other (a TEXT, b INTEGER)")
    con.executemany("INSERT INTO msg VALUES (?, ?, ?, ?)",
                    [(i, f"user{i}@x.pl", f"wiadomość {i} " + "x" * (i % 50), 1.5 * i) for i in range(1, 400)])
    con.executemany("INSERT INTO other VALUES (?, ?)", [(f"o{i}", i) for i in range(50)])
    con.commit()
    con.execute("DELETE FROM msg WHERE id % 7 = 0")  # cells become freeblocks
    con.execute("DELETE FROM msg WHERE id > 300")  # whole pages go to the freelist
    con.commit()
    con.close()
    return path.read_bytes()


def deleted_table(fs, path, name="[deleted] msg"):
    first = fs.preview(path)
    names = [r[0] for r in [b for b in first.blocks if b.get("title") == "Tables"][0]["rows"]]
    if name not in names:
        return first, None
    p = fs.preview(path, page=names.index(name))
    return first, [b for b in p.blocks if b.get("title") == f"Table: {name}"][0]


def sender_id(row):
    return int(re.match(r"user(\d+)@", row[5]).group(1))


def test_freeblocks_and_freelist_recovered_without_live_rows(tmp_path):
    fs = InProcessFs(FakeFs({"/d.db": make(tmp_path)}))
    first, table = deleted_table(fs, "/d.db")
    assert table["columns"] == ["_source_", "_page_", "_offset_", "_rowid_", "id", "sender", "body", "ts"]
    ids = [sender_id(r) for r in table["rows"]]
    assert len(ids) == len(set(ids)) >= 90 and set(ids) <= DELETED
    sources = {r[0] for r in table["rows"]}
    assert {"freeblock", "freelist page"} <= sources
    lost = [r for r in table["rows"] if "lost" in r[2]]
    assert lost and all(r[4] is None and r[6].startswith(f"wiadomość {sender_id(r)}") for r in lost)
    whole = [r for r in table["rows"] if r[3] is not None]
    assert all(r[3] == r[4] == sender_id(r) and r[7] == 1.5 * r[4] for r in whole)
    found = [f for b in first.blocks if b["type"] == "findings" for f in b["items"]]
    assert any(f["kind"] == "deleted_records" for f in found)


def test_secure_delete_leaves_nothing(tmp_path):
    fs = InProcessFs(FakeFs({"/d.db": make(tmp_path, secure=True)}))
    table = deleted_table(fs, "/d.db")[1]
    assert table is None or len(table["rows"]) < 5  # stale copies of moved cells may survive


def test_rows_deleted_in_wal_come_from_older_pages(tmp_path):
    path = tmp_path / "w.db"
    con = sqlite3.connect(path)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA wal_autocheckpoint=0")
    con.execute("CREATE TABLE chat (id INTEGER PRIMARY KEY, text TEXT)")
    con.executemany("INSERT INTO chat VALUES (?, ?)", [(i, f"tajne {i}") for i in range(1, 30)])
    con.commit()
    con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    con.execute("UPDATE chat SET text = 'zmienione' WHERE id = 3")
    con.execute("DELETE FROM chat WHERE id IN (5, 6)")
    con.commit()
    shutil.copy(path, tmp_path / "keep.db")
    db, wal = path.read_bytes(), (tmp_path / "w.db-wal").read_bytes()
    con.close()
    fs = InProcessFs(FakeFs({"/w.db": db, "/w.db-wal": wal}))
    _first, table = deleted_table(fs, "/w.db", "[deleted] chat")
    got = {(r[3], r[5]) for r in table["rows"]}
    assert {(3, "tajne 3"), (5, "tajne 5"), (6, "tajne 6")} <= got
    assert all(r[5] != "zmienione" and r[3] not in (1, 2, 4) for r in table["rows"])
    assert {r[0] for r in table["rows"]} & {"db page (before -wal)", "freeblock"}


def test_records_primitives():
    assert R.varint(b"\x81\x00", 0, 2) == (128, 2) and R.varint(b"\x81", 0, 1) is None
    assert R.varint(b"\xff" * 9, 0, 9) == ((1 << 64) - 1, 9)
    assert R.type_size(10) is None and R.type_size(13) == 0 and R.type_size(15) == 1
    assert R.record(bytes([3, 1, 15, 7]) + b"a", 0, 5) == ([7, "a"], 5)
    assert R.record(bytes([3, 1, 10, 7]), 0, 4) is None  # reserved serial type
    assert R.freeblocks(b"\x00\x04\x00\x08" + b"\x00" * 4, 0) == [] and len(R.freeblocks(
        b"\x00" * 4 + b"\x00\x04\x00\x04", 4)) == 1  # a self-loop stops after one block


def test_hostile_bytes_never_raise(tmp_path):
    data = bytearray(make(tmp_path))
    tables = [TableInfo("msg", 2, ["id", "sender", "body", "ts"], 0), TableInfo("other", 3, ["a", "b"], -1)]
    rnd = random.Random(7)
    for _ in range(60):
        bad = bytearray(data)
        for _ in range(200):
            bad[rnd.randrange(100, len(bad))] = rnd.randrange(256)
        bad[32:36] = rnd.choice([b"\x00\x00\x00\x02", b"\xff\xff\xff\xff", bytes(bad[32:36])])
        assert recover(bytes(bad), tables, lambda *_: False)[1] in (True, False)
    p = preview(bytes(data[:4096]) + b"\xff" * 8192, "cut.db")
    assert p.blocks[-1]["type"] in ("error", "text")


def test_scan_limit_is_reported(tmp_path, monkeypatch):
    from analizator.preview import sqlite_recover

    monkeypatch.setattr(sqlite_recover, "MAX_SCAN", 10)
    fs = InProcessFs(FakeFs({"/d.db": make(tmp_path)}))
    found = [f["kind"] for b in fs.preview("/d.db").blocks if b["type"] == "findings" for f in b["items"]]
    assert "deleted_scan_limited" in found
