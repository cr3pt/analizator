import bz2
import gzip

import pytest

from analizator.contracts.types import FileEntry
from analizator.plugins.standard import ssh_server_logs as ssh
from analizator.timeutil import parse_rfc3339_ns

WIN = "/ProgramData/ssh/logs/sshd.log"
LINUX = "/var/log/sshd.log"
MAC = "/private/var/log/ssh/sshd.log"
AUTH = "Accepted publickey for alice from 2001:db8::1 port 4567 ssh2: ED25519 SHA256:KEY-MUST-NOT-BE-PERSISTED"
FAIL = "Failed password for invalid user bob from 192.0.2.10 port 3456 ssh2 [preauth]"


class FakeFs:
    def __init__(self, files):
        self.files = files
        self.reads = []

    def read(self, path, offset, size):
        self.reads.append(path)
        return self.files[path][offset:offset + size]


def _scan(files):
    fs = FakeFs(files)
    errors = []
    entries = [FileEntry(name, i, "file", len(body)) for i, (name, body) in enumerate(files.items())]
    return list(ssh.scan(fs, entries, errors)), errors, fs.reads


@pytest.mark.parametrize("name", [WIN, WIN.upper(), WIN + ".1.gz", WIN[:-4] + ".LOG.20261114.bz2", LINUX, MAC,
                                  "/var/log/ssh/ssh.log", "/var/log/sshd.log-20261114.gz"])
def test_candidate(name):
    assert ssh.is_ssh_log(FileEntry(name, 1, "file", 100))


@pytest.mark.parametrize("name", ["/var/log/auth.log", "/var/log/secure", "/private/var/log/system.log",
                                  "/ProgramData/ssh/logs/sftp-server.log", "/tmp/sshd.log",
                                  "/ProgramData/ssh/logs/sshd.log.backup/other", "/var/log/ssh.log"])
def test_other_paths_not_selected(name):
    assert not ssh.is_ssh_log(FileEntry(name, 1, "file", 10))


def test_win32_records_have_local_time_pid_and_no_logged_credential():
    text = f"122 2026-02-28 23:56:04.007 {AUTH}\r\n344 2026-02-28 23:56:04.400 {FAIL}\r\n"
    rows, errors, reads = _scan({WIN: text.encode()})
    assert reads == [WIN] and not errors
    assert [a.timestamp_ns for a in rows] == [None, None]
    assert [a.data["source_time"] for a in rows] == ["2026-02-28T23:56:04.007", "2026-02-28T23:56:04.400"]
    assert rows[0].data == {"event": "ssh_login", "client_ip": "2001:db8::1", "user": "alice", "severity": "info",
                            "client_port": 4567, "auth_method": "publickey", "line": 1,
                            "layout": "openssh_windows_file", "source_time": "2026-02-28T23:56:04.007", "pid": 122}
    assert rows[1].data["event"] == "ssh_failed" and rows[1].data["invalid_user"] is True
    assert rows[1].data["pid"] == 344 and "KEY-MUST" not in repr(rows)


def test_unix_clock_rotation_and_no_reread_of_generic_auth_logs():
    iso = "2026-05-01T10:11:12.123456789+02:00"
    linux = f"{iso} host sshd-session[21]: {FAIL}\nNov  2 08:02:03 host sshd: {AUTH}\n"
    files = {LINUX + ".1.gz": gzip.compress(linux.encode()), "/var/log/auth.log": linux.encode(),
             MAC + ".2.bz2": bz2.compress(b"Invalid user guest from 192.0.2.22 port 1234\n")}
    rows, errors, reads = _scan(files)
    assert not errors and set(reads) == {LINUX + ".1.gz", MAC + ".2.bz2"}
    assert [a.data["event"] for a in rows] == ["ssh_failed", "ssh_login", "ssh_invalid_user"]
    assert rows[0].timestamp_ns == parse_rfc3339_ns(iso)
    assert rows[1].timestamp_ns is None and rows[1].data["source_time"] == "Nov  2 08:02:03"
    assert rows[2].timestamp_ns is None and "source_time" not in rows[2].data


def test_rejects_bad_signals_and_only_keeps_validated_metadata():
    valid = "error: maximum authentication attempts exceeded for user from 192.0.2.11 port 4567 ssh2"
    source = "\n".join((f"122 2025-02-29 12:01:03.000 {AUTH}",
                        f"1 2026-07-14 08:17:23.123 {AUTH.replace('4567', '70000')}",
                        f"1 2026-07-14 08:17:23.123 {AUTH.replace('2001:db8::1', 'fake.invalid')}",
                        f"1 2026-07-14 08:17:23.123 {AUTH.replace('ssh2', 'ssh21')}",
                        "1 2026-07-14 08:17:23.123 Invalid user bad from 192.0.2.30 port 999999",
                        f"1 2026-07-14 08:17:23.123 {valid}", AUTH))
    rows, errors, reads = _scan({WIN: source.encode()})
    assert not errors and reads == [WIN]
    assert len(rows) == 1 and rows[0].data["event"] == "ssh_max_auth_attempts"
    assert rows[0].data["line"] == 6 and not rows[0].attack


def test_partial_is_not_login_and_oversized_line_warns():
    partial = AUTH.replace("Accepted", "Partial")
    rows, errors, _ = _scan({LINUX: f"{partial}\n{FAIL}\n".encode()})
    assert len(rows) == 2 and rows[0].data["event"] == "ssh_partial" and not errors
    rows, errors, _ = _scan({LINUX: (("x" * 8193) + "\n" + FAIL).encode()})
    assert len(rows) == 1 and errors == [f"{LINUX}:1: SSH record exceeds 8192 decoded characters"]
