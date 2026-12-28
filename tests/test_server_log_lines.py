import bz2
import gzip
from types import SimpleNamespace

import pytest

from analizator.contracts.types import FileEntry
from analizator.plugins.standard import log_lines
from analizator.timeline import clock_basis
from analizator.timeutil import parse_rfc3339_ns


@pytest.mark.parametrize(("suffix", "compress"), [
    ("", bytes), (".gz", gzip.compress), (".bz2", bz2.compress),
])
def test_log_reader_streams_utf8_and_rotations_without_reading_host(suffix, compress, monkeypatch):
    body = compress(b"\xef\xbb\xbf#Fields: date time\r\n\n2026-01-01 01:02:03\r\nlast")
    item = FileEntry("/server/access.log" + suffix, 1, "file", len(body))
    reads = []

    def read(path, offset, length):
        assert path == item.path and length <= 7
        reads.append(offset)
        return body[offset:offset + length]

    monkeypatch.setattr(log_lines, "READ_CHUNK", 7)
    errors = []
    assert list(log_lines.iter_lines(SimpleNamespace(read=read), item, errors)) == [
        (1, "#Fields: date time"), (2, ""), (3, "2026-01-01 01:02:03"), (4, "last"),
    ]
    assert not errors and len(reads) > 1


def test_log_reader_short_reads_and_damaged_compression_are_reported():
    for path, body, available in (("/x.log", b"one\n", 2), ("/x.log.gz", gzip.compress(b"one\n")[:-6], None)):
        entry = FileEntry(path, 1, "file", len(body))
        errors = []
        fs = SimpleNamespace(read=lambda _, o, n, data=body[:available]: data[o:o + n])
        list(log_lines.iter_lines(fs, entry, errors))
        assert errors == [f"{path}: incomplete or unreadable server log"]


def test_log_reader_preserves_line_numbers_and_marks_bounds(monkeypatch):
    monkeypatch.setattr(log_lines, "MAX_LINE", 8)
    body = b"first\n" + b"x" * 21 + b"\nthird\nfourth"
    fs = SimpleNamespace(read=lambda _, o, n: body[o:o + n])
    entry = FileEntry("/x", 1, "file", len(body))
    errors = []
    assert [n for n, _ in log_lines.iter_lines(fs, entry, errors)] == [1, 3, 4]
    assert errors == ["/x: skipped 1 oversized server log lines"]
    monkeypatch.setattr(log_lines, "MAX_LINES", 1)
    errors.clear()
    assert list(log_lines.iter_lines(fs, entry, errors)) == [(1, "first")]
    assert "line-count limit" in errors[0]


def test_log_reader_stops_on_decompression_budget_and_ignores_deleted_files(monkeypatch):
    monkeypatch.setattr(log_lines, "MAX_OUTPUT", 20)
    body = gzip.compress(b"event\n" * 100)
    fs = SimpleNamespace(read=lambda _, o, n: body[o:o + n])
    errors = []
    entry = FileEntry("/x.gz", 1, "file", len(body))
    assert len(list(log_lines.iter_lines(fs, entry, errors))) == 3
    assert errors == ["/x.gz: server log decompressed-byte limit reached"]
    errors.clear()
    deleted = FileEntry("/x.gz", 1, "file", len(body), False)
    fs.read = lambda *_: pytest.fail("deleted log accessed")
    assert list(log_lines.iter_lines(fs, deleted, errors)) == [] and not errors


def test_server_source_timestamp_is_only_normalized_when_zone_is_known():
    raw = "2026-01-01T10:01:02+01:00"
    assert clock_basis("server.apache", "access", parse_rfc3339_ns(raw), {"source_time": raw})[0] == "source_clock"
    assert clock_basis("server.nginx", "error", None, {"source_time": "2026-01-01T10:01:02"})[0] == "missing"


def test_log_reader_resolves_the_file_once_when_stream_read_is_available():
    chunks = [b"one\nt", b"wo\n"]
    size = sum(map(len, chunks))
    entry = FileEntry("/app/access.log", 7, "file", size)
    opened = []

    def streaming(path, total, chunk_size):
        opened.append((path, total, chunk_size))
        yield from chunks

    def direct(*_):
        pytest.fail("the log was resolved again instead of using the open stream")

    errors = []
    fs = SimpleNamespace(stream_chunks=streaming, read=direct)
    assert list(log_lines.iter_lines(fs, entry, errors)) == [(1, "one"), (2, "two")]
    assert opened == [(entry.path, size, log_lines.READ_CHUNK)]
    assert not errors


def test_archive_suffix_does_not_override_real_log_encoding():
    for path, body in (("/access.log", gzip.compress(b"one\ntwo\n")),
                       ("/access.log.1", bz2.compress(b"one\ntwo\n")),
                       ("/access.log.gz", b"one\ntwo\n")):
        opened = []

        def tiny_chunks(name, *_, body=body, opened=opened):
            opened.append(name)
            for i in range(len(body)):
                yield body[i:i + 1]

        fs = SimpleNamespace(stream_chunks=tiny_chunks)
        errors = []
        entry = FileEntry(path, 1, "file", len(body))
        assert list(log_lines.iter_lines(fs, entry, errors)) == [(1, "one"), (2, "two")]
        assert opened == [path] and not errors
