"""Synthetic, inert web log fixtures exercising the evidence-file interface."""
import bz2
import gzip

import pytest

from analizator.contracts.types import FileEntry
from analizator.plugins.standard import web_logs
from analizator.timeutil import source_clock, to_iso


class Evidence:
    fs_type = "synthetic"

    def __init__(self, files: dict[str, bytes]):
        self.files = files
        self.read_paths: set[str] = set()

    def walk(self, path: str = "/"):
        for inode, (name, data) in enumerate(self.files.items(), 1):
            yield FileEntry(name, inode, "file", len(data))

    def stat(self, path: str) -> FileEntry:
        return next(e for e in self.walk() if e.path == path)

    def read(self, path: str, offset: int, size: int) -> bytes:
        self.read_paths.add(path)
        return self.files[path][offset:offset + size]

    def xattrs(self, path: str) -> dict[str, bytes]:
        return {}


def test_apache_access_common_combined_and_vhost_omit_sensitive_fields():
    access = '/var/log/apache2/access.log.1.gz'
    vhosts = '/var/log/apache2/other_vhosts_access.log'
    fs = Evidence({
        access: gzip.compress(
            b'unrecognized layout\n'
            b'192.0.2.1 PRIVATE_ID PRIVATE_USER [10/Oct/2000:13:55:36 -0700] '
            b'"GET /catalog?key=PRIVATE_QUERY HTTP/1.1" 200 2326\n'
            b'2001:db8::1 - - [10/Oct/2000:13:55:36 +0200] "HEAD /details;token=PRIVATE_VALUE HTTP/2.0" 304 - '
            b'"https://example.invalid/?password=PRIVATE_REFERRER" "browser \\" PRIVATE_AGENT"\n'
            b'192.0.2.1 - - [10/Feb/2000:13:55:36 -0700] '
            b'"GET / HTTP/1.1" 200 10 "x" "y" "PRIVATE_CUSTOM_FIELD"\n'
        ),
        vhosts: (
            b'example.invalid:80 192.0.2.1 - - [10/Oct/2000:13:55:36 -0000] '
            b'"GET /hello HTTP/1.0" 200 12 "-" "PRIVATE_AGENT"\n'
        ),
    })
    errors: list[str] = []
    first, second, third = web_logs.scan_apache(fs, fs.walk(), errors)
    assert not errors
    assert (first.module, first.kind, first.source_path) == ('server.apache', 'web_access', access)
    assert to_iso(first.timestamp_ns) == '2000-10-10T20:55:36.000000000Z'
    assert first.data["source_time"] == "2000-10-10T13:55:36-07:00"
    assert first.data["line"] == 2
    assert first.data["request_path"] == "/catalog"
    assert first.data["client_ip"] == "192.0.2.1"
    assert first.data["status"] == 200 and first.data["bytes_sent"] == 2326
    assert second.data["request_path"] == "/details" and second.data["client_ip"] == "2001:db8::1"
    assert "bytes_sent" not in second.data
    assert third.timestamp_ns is None and third.data["timestamp_basis"] == "unknown_zone"
    assert "PRIVATE_" not in repr([first, second, third])


def test_apache_modern_legacy_and_nginx_error_timestamps_have_no_offset():
    apache = '/private/var/log/apache2/error_log-20261216'
    nginx = '/var/log/nginx/error.log.3.bz2'
    fs = Evidence({
        apache: (
            b'[Fri Sep  9 10:42:29.902022 2011] [core:error] [pid 35708:tid 4328636416] '
            b'[client 192.0.2.1] AH00124: PRIVATE_MESSAGE\n'
            b'[Wed Oct 11 14:32:52 2000] [error] [client 192.0.2.10] PRIVATE_TEXT\n'
        ),
        nginx: bz2.compress(
            b'2026/12/16 09:10:11 [warn] 15#15: *27 PRIVATE_ERROR, request: "GET /?PRIVATE_QUERY HTTP/2.0"\n'
            b'2026/12/32 09:10:11 [error] 15#15: invalid date\n'
        ),
    })
    errors: list[str] = []
    one, two = web_logs.scan_apache(fs, fs.walk(), errors)
    three, = web_logs.scan_nginx(fs, fs.walk(), errors)
    assert not errors
    assert one.kind == two.kind == three.kind == "web_error"
    assert [a.timestamp_ns for a in (one, two, three)] == [None] * 3
    assert [source_clock(a.data["source_time"])[2] for a in (one, two, three)] == ["unknown"] * 3
    assert one.data["source_time"] == "2011-09-09T10:42:29.902022"
    assert (one.data["component"], one.data["code"], one.data["pid"]) == ("core", "AH00124", 35708)
    assert "component" not in two.data
    assert (three.data["server_level"], three.data["connection"]) == ("warn", 27)
    assert three.module == "server.nginx"
    assert "PRIVATE_" not in repr([one, two, three])


@pytest.mark.parametrize("request_line", [
    "GET https://PRIVATE_USER:PRIVATE_PASSWORD@example.invalid/page HTTP/1.1",
    "GET //PRIVATE_USER@example.invalid/page HTTP/1.1",
    "CONNECT PRIVATE_CREDENTIALS:443 HTTP/1.1",
    "-",
])
def test_nginx_does_not_store_absolute_or_invalid_request_targets(request_line):
    fs = Evidence({
        "/usr/local/nginx/logs/access.log": (
            f'2001:db8::10 - - [10/Oct/2000:13:55:36 +0530] "{request_line}" 401 95 "-" "-"\n'
        ).encode(),
    })
    errors: list[str] = []
    artifact, = web_logs.scan_nginx(fs, fs.walk(), errors)
    assert not errors
    assert to_iso(artifact.timestamp_ns) == "2000-10-10T08:25:36.000000000Z"
    assert "request_path" not in artifact.data and "PRIVATE_" not in repr(artifact)


def test_candidates_are_exact_allocated_paths_and_event_count_is_bounded(monkeypatch):
    line = b'192.0.2.1 - - [10/Oct/2000:13:55:36 +0000] "GET /a HTTP/1.1" 200 1\n'
    fs = Evidence({
        "/var/log/nginx-old/access.log": line,
        "/tmp/www/var/log/nginx/access.log": line,
        "/var/log/nginx/extras/access.log": line,
        "/var/log/nginx/access.log.backup": line,
        "/var/log/nginx/error.log": line,
        "/var/log/nginx/access.log.1": line * 3,
    })
    symlink = FileEntry("/var/log/nginx/access.log.2", 7, "symlink", len(line))
    deleted = FileEntry("/var/log/nginx/access.log.3", 8, "file", len(line), allocated=False)
    monkeypatch.setattr(web_logs, "MAX_EVENTS_PER_FILE", 2)
    errors: list[str] = []
    results = list(web_logs.scan_nginx(fs, [*fs.walk(), symlink, deleted], errors))
    assert len(results) == 2 and errors == [
        "/var/log/nginx/error.log: no supported server log records found",
        "/var/log/nginx/access.log.1: server log event limit reached",
    ]
    assert fs.read_paths == {"/var/log/nginx/error.log", "/var/log/nginx/access.log.1"}
    assert list(web_logs.scan_apache(fs, fs.walk(), [])) == []
