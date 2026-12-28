from __future__ import annotations

import gzip

from analizator.contracts.types import FileEntry
from analizator.plugins.standard import iis_logs


class Evidence:
    def __init__(self, content: bytes):
        self.content = content
        self.opens = []

    def read(self, path, offset, size):
        self.opens.append(path)
        return self.content[offset:offset + size]


def _entry(content: bytes, path: str = "/InetPub/logs/LogFiles/W3SVC17/u_ex260101.log"):
    return FileEntry(path, 1, "file", len(content))


def test_schema_order_changes_and_secrets_are_omitted():
    text = (
        b"#Software: Microsoft Internet Information Services 10.0\r\n"
        b"#Fields: date time c-ip s-ip cs-method cs-uri-stem cs-uri-query "
        b"cs(Cookie) cs(Authorization) cs(Referer) cs-username sc-status sc-substatus time-taken\r\n"
        b"2026-01-01 05:14:00 2001:db8::1 192.0.2.10 GET /home?secret=hidden#fragment "
        b"token=abc authcookie authheader https://server/path?pass=secret username 200 0 42\r\n"
        b"#Fields: sc-status date time cs-method cs-uri-stem s-port\r\n"
        b"404 2026-01-01 06:00:00 GET /about 443\r\n"
    )
    entry = _entry(text)
    errors = []
    results = list(iis_logs.scan(Evidence(text), [entry], errors))
    assert not errors
    assert len(results) == 2
    first, second = results
    assert (first.module, first.kind, first.source_path) == (
        "server.iis", "iis_access_log", entry.path,
    )
    assert first.timestamp_ns == 1767244440000000000
    assert first.data == {
        "severity": "info", "line": 3, "site_id": "17", "source_time": "2026-01-01T05:14:00Z",
        "client_ip": "2001:db8::1", "server_ip": "192.0.2.10", "method": "GET",
        "uri_stem": "/home", "status": 200, "substatus": 0, "time_taken_ms": 42,
    }
    assert second.data["status"] == 404
    assert second.data["server_port"] == 443
    assert second.data["line"] == 5


def test_bad_header_disables_previous_schema_and_reports_errors():
    text = (
        b"#Fields: date time sc-status\n2026-01-01 00:00:00 200\n"
        b"#Fields: date time date\n2026-01-01 00:00:01 200\n"
        b"#Fields: date time sc-status\n2026-02-31 00:00:02 200\n"
        b"9999-12-30 00:00:00 200\n2026-01-01 00:00:03 503\n"
    )
    errors = []
    results = list(iis_logs.scan(Evidence(text), [_entry(text)], errors))
    assert [a.data["status"] for a in results] == [200, 503]
    assert len(errors) == 1 and "3 " in errors[0]


def test_detection_and_bounded_gzip_scan(monkeypatch):
    text = gzip.compress(b"#Fields: date time\n2026-01-01 00:00:00\n2026-01-01 00:00:01")
    entry = _entry(text, r"\inetpub\logs\LOGFILES\w3svc1\u_ex.log.gz")
    unrelated = _entry(text, "/logs/W3SVC2/u_ex.log.gz")
    deleted = FileEntry(entry.path, 2, "file", len(text), allocated=False)
    directory = FileEntry(entry.path, 3, "dir", len(text))
    assert iis_logs.is_iis_log(entry)
    assert not any(map(iis_logs.is_iis_log, (unrelated, deleted, directory)))
    monkeypatch.setattr(iis_logs, "MAX_EVENTS", 1)
    errors = []
    results = list(iis_logs.scan(Evidence(text), [entry, unrelated, deleted, directory], errors))
    assert len(results) == 1 and results[0].data["line"] == 2
    assert len(errors) == 1 and "limit" in errors[0]
