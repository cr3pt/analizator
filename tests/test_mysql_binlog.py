"""T-061d. Binary logs written by MySQL 8 and MariaDB 10.11 using binlog.sql."""
import json
import struct
from pathlib import Path

import pytest

from analizator.artifacts.mysql_binlog import MAGIC, events
from analizator.artifacts.mysql_rows import Reader, TableMap, changes
from analizator.fsbackend import InProcessFs
from analizator.gui.jobs import detector_help
from analizator.preview.run import FsSource
from tests.test_preview_mysql import DATA, DirFs, block


def parse(raw):
    errors = []
    records = list(events(FsSource(DirFs({"/a": raw}), "/a", len(raw)), errors))
    return records, errors


@pytest.mark.parametrize("kind", ["mysql8", "mariadb"])
def test_real_binlog_scan_and_preview(kind):
    path = f"/db/{kind}-bin.000001"
    raw = (DATA / Path(path).name).read_bytes()
    fs = InProcessFs(DirFs({path: raw}))
    arts = []
    assert fs.scan(["mysql"], arts.append) == []
    assert all(a.module == "mysql" and a.source_path == path for a in arts)
    inserts = [a.data for a in arts if a.kind == "binlog_insert"]
    assert len(inserts) == 2 and inserts[0]["offset"] == inserts[1]["offset"]
    assert [a["row"] for a in inserts] == [1, 2]
    assert list(inserts[1]["after"].values()) == [2, "remove", "-4.25", "old"]
    update, = [a for a in arts if a.kind == "binlog_update"]
    data = update.data
    assert data["gtid"].endswith(":4") if kind == "mysql8" else data["gtid"] == "0-17-4"
    assert data["table"] == "changes" and data["database"] == "ledger" and data["server_id"] == 17
    assert list(data["before"]) == (["id", "label", "amount", "note"] if kind == "mysql8"
                                    else ["@1", "@2", "@3", "@4"])
    assert list(data["before"].values()) == [1, "Zażółć", "12.50", None]
    assert list(data["after"].values()) == [1, "Zażółć", "17.75", "paid"]
    assert update.timestamp_ns == int.from_bytes(raw[data["offset"]:data["offset"] + 4], "little") * 10**9
    assert next(a.data["before"] for a in arts if a.kind == "binlog_delete") == inserts[1]["after"]
    assert any("CREATE TABLE changes" in a.data.get("sql", "") for a in arts)
    preview = fs.preview(path)
    assert preview.plugin == "mysql"
    row, = [r for r in block(preview, "Binlog")["rows"] if r[4] == "UPDATE"]
    assert row[0] == data["offset"] and row[3] == data["gtid"] and row[1].endswith("Z")
    assert json.loads(row[-2]) == data["before"] and json.loads(row[-1]) == data["after"]


def test_corrupt_binlog_preserves_only_checked_prefix():
    raw = bytearray((DATA / "mysql8-bin.000001").read_bytes())
    records, _ = parse(bytes(raw))
    update = next(e for e in records if e["op"] == "UPDATE")
    raw[update["offset"] + 23] ^= 1
    records, errors = parse(bytes(raw))
    assert "CRC32" in errors[0] and records[-1]["offset"] < update["offset"]
    p = InProcessFs(DirFs({"/x": bytes(raw)})).preview("/x")
    assert "CRC32" in block(p, "Binlog warnings")["items"][0]["detail"]


def test_sparse_bitmaps_and_null_are_distinct():
    tab = TableMap("shop", "t", bytes([3, 3, 3]), [b""] * 3, ["a", "b", "c"], {0})
    # v2 UPDATE: key only in the first image, explicit NULL in the last column after.
    r = Reader(bytes.fromhex("0100 0200 03 01 04 00 ffffffff 01"))
    row, = changes(r, 31, tab)
    assert row["before"] == {"a": 4294967295} and row["after"] == {"c": None}


def test_truncated_events_no_checksum_and_page_boundary():
    for tail in (b"", bytes(17), bytes(19), bytes(9) + b"\xff" * 10):
        records, errors = parse(MAGIC + tail)
        assert not records and errors
    body = bytes(14) + b"BEGIN"
    query = struct.pack("<IBIIIH", 10, 2, 1, 19 + len(body), 0, 0) + body
    p = InProcessFs(DirFs({"/x": MAGIC + query * 251})).preview("/x", page=1)
    assert len(block(p, "Binlog")["rows"]) == 1
    assert block(p, "Binlog")["rows"][0][8] == "BEGIN"


def test_logs_uuid_and_invalid_tablespace():
    files = {"/db/auto.cnf": b"[auto]\nserver-uuid=12345678-1234-1234-1234-123456789abc\n",
             "/db/general.log": b"2024-01-01T00:00:00.123456Z  4 Query SELECT\n  42\n",
             "/db/slow.log": b"# Time: 240101 00:00:00\n# Query_time: 2.5 Rows_examined: 9\n"
                             b"SET timestamp=1704067200;\nSELECT 1;\n",
             "/db/hostname.err": b"2024-01-01 01:00:00 0 [Warning] Example\n",
             "/db/mysql.ibd": b"damaged", "/other/regular.000001": b"unrelated"}
    out = []
    errors = InProcessFs(DirFs(files)).scan(["mysql"], out.append)
    assert len(errors) == 1 and "mysql.ibd" in errors[0]
    by_kind = {a.kind: a for a in out}
    assert len(out) == 4 and by_kind["server_uuid"].data["server_uuid"].endswith("9abc")
    assert by_kind["general_log"].timestamp_ns == 1704067200123456000
    assert by_kind["general_log"].data["argument"] == "SELECT\n  42"
    assert by_kind["slow_log"].timestamp_ns == 1704067200000000000
    assert by_kind["slow_log"].data["rows_examined"] == "9"
    assert by_kind["error_log"].timestamp_ns is None and by_kind["error_log"].data["level"] == "Warning"
    assert "mysql" in detector_help()


def test_only_live_account_metadata(monkeypatch):
    from types import SimpleNamespace

    from analizator.preview import innodb_pages, innodb_rows, innodb_sdi

    fields = ("Host", "User", "authentication_string", "plugin", "account_locked")
    table = SimpleNamespace(name="user", columns=[SimpleNamespace(name=n) for n in fields])
    values = ["localhost", "demo", "sensitive", "caching_sha2_password", "Y"]
    monkeypatch.setattr(innodb_pages, "Space", lambda src: None)
    monkeypatch.setattr(innodb_pages, "scan_leaves", lambda space: ([], None))
    monkeypatch.setattr(innodb_sdi, "tables", lambda space: [table])
    monkeypatch.setattr(innodb_rows, "rows", lambda *args: [
        SimpleNamespace(source=src, values=values) for src in ("deleted", innodb_rows.LIVE)])
    out = []
    assert InProcessFs(DirFs({"/mysql.ibd": b"data"})).scan(["mysql"], out.append) == []
    account, = out
    assert account.data == {"host": "localhost", "user": "demo", "plugin": "caching_sha2_password",
                            "account_locked": "Y"}
