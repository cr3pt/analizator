"""Large synthetic MySQL evidence, independent of any database server."""
import io
from types import SimpleNamespace

import pytest

from analizator.artifacts.mysql_binlog import HEADER, MAGIC, events
from analizator.artifacts.mysql_rows import Reader, TableMap, changes
from analizator.contracts.types import FileEntry
from analizator.ipc.frames import read_frame, write_frame
from analizator.plugins.standard.mysql import _logs, scan_mysql
from analizator.preview.innodb_pages import InnoDBError, scan_leaves
from analizator.preview.innodb_sdi import sdi_objects


def query(text):
    payload = bytes(14) + text
    return HEADER.pack(1, 2, 1, HEADER.size + len(payload), 0, 0) + payload


def test_large_query_and_following_event():
    payload = b"x" * (16 << 20) + b"END"
    data = MAGIC + query(payload) + query(b"COMMIT")

    def read(offset, size):
        assert size <= 1 << 20
        return data[offset:offset + size]

    src = SimpleNamespace(size=len(data), read=read)
    errors = []
    first, second = events(src, errors, limit=None)
    assert not errors and not first["truncated"]
    assert len(first["sql"]) == len(payload) and first["sql"].endswith("END")
    assert second["sql"] == "COMMIT"
    assert not list(events(src, errors)) and "exceeds" in errors[0]


def test_binlog_row_and_long_log_lines():
    value = b"x" * 25000 + b"END"
    tab = TableMap("test", "t", bytes([252]), [bytes([4])], ["body"], set())
    payload = bytes([0, 0, 1, 1, 0]) + len(value).to_bytes(4, "little") + value
    row, = changes(Reader(payload), 23, tab, preview=False)
    assert row["after"]["body"] == value.decode()
    text = "1 Query SELECT\n" + value.decode() + "\n# Time: 240101 00:00:00\nSELECT\n" + value.decode()
    general, slow = _logs(text)
    assert general[2]["argument"] == slow[2]["sql"] == "SELECT\n" + value.decode()


def test_uuid_after_old_prefix():
    uuid = "12345678-1234-1234-1234-123456789abc"
    raw = b"#" * 70000 + b"\nserver-uuid=" + uuid.encode()
    fs = SimpleNamespace(read=lambda path, offset, n: raw[offset:offset + n])
    errors = []
    art, = scan_mysql(fs, [FileEntry("/auto.cnf", 1, "file", len(raw))], errors)
    assert not errors and art.data["server_uuid"] == uuid


@pytest.mark.parametrize("parser", [scan_leaves, sdi_objects])
def test_unreadable_tablespace_header_is_reported(parser):
    space = SimpleNamespace(pages=2, page_size=16384, src=SimpleNamespace(read=lambda off, n: b""))
    with pytest.raises(InnoDBError, match="page 0"):
        parser(space)


@pytest.mark.parametrize("suffix", ["", "🙂", "ż" * 100])
def test_streamed_result_segment_boundaries(suffix):
    result = {"type": "artifact", "data": "x" * 200 + suffix}
    buf = io.BytesIO()
    write_frame(buf, result, 17, results=True)
    buf.seek(0)
    assert read_frame(buf, 17, results=True) == result
    assert read_frame(buf) is None


def test_large_tablespace_and_live_public_metadata_only(monkeypatch):
    from analizator.preview import innodb_pages, innodb_rows, innodb_sdi

    fields = ("Host", "User", "authentication_string", "plugin")
    table = SimpleNamespace(name="user", columns=[SimpleNamespace(name=name) for name in fields])
    monkeypatch.setattr(innodb_pages, "Space", lambda src: src)
    monkeypatch.setattr(innodb_pages, "scan_leaves", lambda space: ([], None))
    monkeypatch.setattr(innodb_sdi, "tables", lambda space: [table])
    values = ["x" * 512, "user", "private", "plugin"]
    monkeypatch.setattr(innodb_rows, "rows", lambda *args: [
        SimpleNamespace(source=kind, values=values) for kind in ("deleted", innodb_rows.LIVE)])
    errors = []
    fs = SimpleNamespace(read=lambda path, offset, n: b"data")
    hit, = scan_mysql(fs, [FileEntry("/mysql.ibd", 1, "file", 513 << 20)], errors)
    assert not errors and hit.data == {"host": values[0], "user": "user", "plugin": "plugin"}
