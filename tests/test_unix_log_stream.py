from __future__ import annotations

import bz2
import gzip
import struct
from types import SimpleNamespace

import pytest

from analizator.artifacts import unix_log_stream
from analizator.contracts.types import FileEntry
from analizator.fs.tsk import TskFileSystem
from analizator.plugins.standard import unix_auth, unix_logins, unix_packages, unix_syslog


class Evidence:
    def __init__(self, path, body):
        self.body = body
        self.entry = FileEntry(path, 1, "file", len(body))

    def read(self, _path, offset, size):
        assert size <= 1 << 20
        return self.body[offset:offset + size]


@pytest.mark.parametrize(("suffix", "codec"), [(".gz", gzip), (".bz2", bz2)])
def test_compressed_multiple_members_reach_log_tail(suffix, codec, monkeypatch):
    cases = (
        (unix_auth.scan_authlog, "/var/log/auth.log",
         b"Jan 12 00:00:00 host sshd[1]: Accepted publickey for account from 192.0.2.1 port 35 ssh2\n"),
        (unix_syslog.scan_syslog, "/var/log/syslog", b"Jan 12 00:00:00 host kernel: sample\n"),
        (unix_packages.scan_packages, "/var/log/dpkg.log", b"2025-01-12 00:00:00 install demo <none> 1\n"),
    )
    monkeypatch.setattr(unix_log_stream, "BLOCK", 23)
    for scan, path, line in cases:
        fs = Evidence(path + suffix, codec.compress(line[:12]) + codec.compress(line[12:] + line * 31))
        errors = []
        assert len(list(scan(fs, [fs.entry], errors))) == 32
        assert errors == []


@pytest.mark.parametrize(("suffix", "codec"), [(".gz", gzip), (".bz2", bz2)])
def test_utmp_streaming_and_truncation_are_observable(suffix, codec, monkeypatch):
    monkeypatch.setattr(unix_log_stream, "BLOCK", 17)
    row = bytearray(unix_logins.UTMP_SIZE)
    struct.pack_into("<hxxi", row, 0, 7, 42)
    row[44:48] = b"user"
    good = codec.compress(row) + codec.compress(row)
    fs = Evidence("/var/log/wtmp.1" + suffix, good)
    errors = []
    got = list(unix_logins.scan_logins(fs, [fs.entry], errors))
    assert [a.data["offset"] for a in got] == [0, 384] and not errors
    for damaged in (good[:-3], good + codec.compress(b"x")):
        fs = Evidence(fs.entry.path, damaged)
        errors = []
        assert list(unix_logins.scan_logins(fs, [fs.entry], errors))
        assert errors and "incomplete" in errors[0]


def test_oversized_line_produces_precise_warning_and_later_line_is_read(monkeypatch):
    monkeypatch.setattr(unix_log_stream, "MAX_LINE", 20)
    fs = Evidence("/var/log/syslog.gz", gzip.compress(b"x" * 100 + b"\nkept\n"))
    errors = []
    assert list(unix_log_stream.lines(fs, fs.entry, errors)) == ["kept"]
    assert errors == [f"{fs.entry.path}: line 1 exceeds 20 bytes; line not checked"]


def test_lastlog_includes_removed_high_uid_in_sparse_extent():
    uid = 96_000
    n = unix_logins.LASTLOG_SIZE
    off = uid * n
    target = unix_logins.LASTLOG
    pwd = b"root:x:0:0:root:/root:/bin/sh\n"
    reads = []
    def read(path, start, size):
        if path == unix_logins.PASSWD:
            return pwd[start:start+size]
        reads.append((start, size))
        assert (start, size) == (off, n)
        return struct.pack("<i", 1_000_000) + bytes(n - 4)

    entries = [FileEntry(target, 1, "file", 2**32 * n),
               FileEntry(unix_logins.PASSWD, 2, "file", len(pwd))]
    fs = SimpleNamespace(read=read, logical_data_ranges=lambda _: [(off + 1, off + n)])
    errors = []
    results = list(unix_logins.scan_logins(fs, entries, errors))
    assert [row.data["uid"] for row in results] == [uid]
    assert results[0].data["user"] == ""
    assert reads == [(off, n)] and not errors


def test_ext_sparse_ranges_require_contiguous_valid_metadata():
    entry = FileEntry("/var/log/lastlog", 21, "file", 12_288)
    class Attr(list):
        info = SimpleNamespace(type=1, name=None, flags=4, size=entry.size)
    class File(list):
        info = SimpleNamespace(meta=SimpleNamespace(addr=entry.inode, size=entry.size))
    def run(off, flags):
        return SimpleNamespace(offset=off, len=1, flags=flags, addr=4)
    fs = TskFileSystem.__new__(TskFileSystem)
    fs.fs_type = "ext4"
    fs._tsk = SimpleNamespace(TSK_FS_ATTR_TYPE_DEFAULT=1, TSK_FS_ATTR_NONRES=4)
    fs._fs = SimpleNamespace(info=SimpleNamespace(block_size=4096, block_count=100))
    fs._open = lambda _: File([Attr([run(0, 0), run(1, 2), run(2, 0)])])
    assert fs.logical_data_ranges(entry) == [(0, 4096), (8192, 12288)]
    fs._open = lambda _: File([Attr([run(0, 0), run(2, 2)])])
    assert fs.logical_data_ranges(entry) is None


def test_apt_result_continuations_keep_all_packages():
    names = [f"pkg{i}:amd64" for i in range(unix_packages.PACKAGES_PER_PART * 2 + 5)]
    data = "\n".join(("Start-Date: 2025-01-12  00:00:00", "Install: " + ", ".join(f"{p} (1)" for p in names), ""))
    fs = Evidence("/var/log/apt/history.log.1.gz", gzip.compress(data.encode()))
    errors = []
    artifacts = list(unix_packages.scan_packages(fs, [fs.entry], errors))
    assert not errors
    assert [a.data["transaction_part"] for a in artifacts] == [1, 2, 3]
    assert all(a.data["transaction_packages"] == len(names) for a in artifacts)
    assert [name for a in artifacts for name in a.data["packages"]["install"]] == names


def test_lastlog_dense_fallback_does_not_filter_uids():
    n = unix_logins.LASTLOG_SIZE
    # The record remains even though passwd does not contain its UID.
    raw = bytes(n) + struct.pack("<i", 1_000_000) + bytes(n - 4)
    seen = list(unix_logins.parse_lastlog(lambda off, n: raw[off:off+n], len(raw), {0: "root"}))
    assert [rec[0] for rec in seen] == [1]
