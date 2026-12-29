"""Small synthetic fixtures for native PostgreSQL log formats and safe defaults."""
import csv
import gzip
import io
import json

import pytest

from analizator.contracts.types import FileEntry
from analizator.plugins.standard import postgresql_logs


class Evidence:
    def __init__(self, path, payload):
        self.payload = {path: payload}
        self.reads = []

    def read(self, path, offset, length):
        self.reads.append((path, offset, length))
        return self.payload[path][offset:offset + length]


def _scan(path, raw):
    fs = Evidence(path, raw)
    errors = []
    entries = [FileEntry("/unrelated.csv", 1, "file", len(raw)),
               FileEntry(path, 2, "file", len(raw), allocated=False),
               FileEntry(path, 3, "file", len(raw))]
    hits = list(postgresql_logs.scan(fs, entries, errors))
    assert {read[0] for read in fs.reads} <= {path}
    return hits, errors


def _csv(*rows):
    buf = io.StringIO(newline="")
    csv.writer(buf).writerows(rows)
    return buf.getvalue().encode()


def _row(stamp="2026-03-10 15:10:30.123 UTC", code="28P01", message="sensitive", i="1"):
    return [stamp, "dfir", "lab", "123", "[2001:db8::1]:5432", "6551abaa.7b", i, "", stamp, "", "0",
            "FATAL", code, message, "secret=abcdef", "", "", "", "", "SELECT password", "", "", "",
            "client backend", "", "0"]


def test_native_csv_gzip_multiline_and_metadata_only():
    data = _csv(_row(message='Never publish "secret"\nselect secret'), _row(
        stamp="2026-03-10 16:10:30.123 +01", code="00000", i="2"))
    hits, errors = _scan("/var/log/postgresql/postgresql-17-main.csv.1.gz", gzip.compress(data))
    assert not errors and len(hits) == 2
    assert {a.kind for a in hits} == {"postgresql_csv_log"}
    first, second = hits
    assert first.timestamp_ns == second.timestamp_ns
    assert [a.data["line"] for a in hits] == [1, 3]
    assert first.data["remote_ip"] == "2001:db8::1" and first.data["remote_port"] == 5432
    assert first.data["event"] == "password_authentication_failed"
    assert first.data["session_line"] == 1 and second.data["session_line"] == 2
    assert all(s not in repr(hits) for s in ("secret", "SELECT", "abcdef"))


def test_json_windows_preserves_ambiguous_time_and_whitelists_fields():
    value = {"timestamp": "2026-10-25 01:15:12.123 CET", "pid": 123, "line_num": 1,
             "session_id": "6551abaa.7b", "error_severity": "LOG", "message": "sensitive",
             "remote_host": "192.0.2.1", "remote_port": 1222, "statement": "DROP test"}
    hits, errors = _scan("/Program Files/PostgreSQL/18/data/log/postgresql-2026-10-25_011512.json",
                         (json.dumps(value) + "\n").encode())
    assert not errors and len(hits) == 1
    assert hits[0].kind == "postgresql_json_log"
    assert hits[0].timestamp_ns is None and hits[0].data["source_time"] == value["timestamp"]
    assert hits[0].data["remote_ip"] == "192.0.2.1" and hits[0].data["remote_port"] == 1222
    assert "sensitive" not in repr(hits) and "DROP" not in repr(hits)


def test_native_stderr_with_known_log_prefix():
    hits, errors = _scan("/var/lib/pgsql/17/data/log/postgresql-Mon.log",
                         b'2026-03-10 11:15:12.123 UTC [123] user@db FATAL:  password authentication failed for user "secret"\n'
                         b'2026-03-10 11:15:12.123 UTC [123] user@db DETAIL:  opaque token\n')
    assert not errors and len(hits) == 1
    assert hits[0].kind == "postgresql_text_log" and hits[0].data["severity"] == "medium"
    assert "secret" not in repr(hits) and "token" not in repr(hits)


@pytest.mark.parametrize("value", [b'2026-10-25,123,ERROR,a,b,c\n', b'"truncated field\n'])
def test_non_postgresql_or_truncated_csv_warns_without_publishing(value):
    hits, errors = _scan("/var/log/postgresql/postgresql-18-main.csv", value)
    assert not hits and any("no recognized PostgreSQL" in error for error in errors)


def test_long_csv_record_keeps_later_records_and_physical_line_numbers():
    limit = csv.field_size_limit()
    raw = _csv(_row(), _row(message="secret" * 40_000 + "\nmore" * 40, i="2"), _row(i="3"))
    hits, errors = _scan("/opt/homebrew/var/postgresql@17/log/postgresql-2026-10-25.csv", raw)
    assert not errors and [a.data["line"] for a in hits] == [1, 2, 43]
    assert "secret" not in repr(hits)
    assert csv.field_size_limit() == limit


def test_short_read_does_not_emit_source_bytes():
    path = "/var/log/postgresql/postgresql-18-main.log"
    fs = Evidence(path, b"secret")
    errors = []
    assert not list(postgresql_logs.scan(fs, [FileEntry(path, 1, "file", 100)], errors))
    assert "unreadable server log" in errors[0] and "secret" not in repr(errors)


def test_entry_selection_is_specific_and_long_lines_are_read():
    path = "/var/log/postgresql/postgresql-18-main.log"
    assert not postgresql_logs.is_postgresql_log(FileEntry("/home/x/postgresql-18-main.log", 1, "file", 10))
    assert not postgresql_logs.is_postgresql_log(FileEntry("/var/log/postgresql/other.log", 1, "file", 10))
    assert not postgresql_logs.is_postgresql_log(FileEntry(path, 1, "file", 10, allocated=False))
    assert postgresql_logs.is_postgresql_log(FileEntry(path, 1, "file", 10))
    hits, errors = _scan(path, b"2026-03-10 15:10:30 UTC [123] LOG: " + b"secret" * 30_000)
    assert len(hits) == 1 and not errors and "secret" not in repr(hits)
