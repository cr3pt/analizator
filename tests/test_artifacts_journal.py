# FILE: tests/test_artifacts_journal.py
import os
import shutil
import struct
import subprocess

import pytest
from journal_build import HSIZE, build

from analizator.artifacts.linux_journal_format import Journal, JournalError, header
from analizator.contracts.types import FileEntry
from analizator.plugins.standard.linux_journal import scan_journal

T0 = 1_700_000_000_000_000
SSH = b"Accepted publickey for root from 198.51.100.7 port 41000 ssh2"
SUDO = b"anna : TTY=pts/0 ; PWD=/home/anna ; USER=root ; COMMAND=/usr/bin/id"
ENTRIES = [(T0, {"SYSLOG_IDENTIFIER": b"sshd", "MESSAGE": SSH, "_PID": b"42", "_HOSTNAME": b"web"}),
           (T0 + 1, {"SYSLOG_IDENTIFIER": b"sudo", "MESSAGE": SUDO, "_HOSTNAME": b"web"}),
           (T0 + 2, {"_COMM": b"cron", "MESSAGE": b"x" * 3000, "_HOSTNAME": b"web", "BIN": b"\xff\x00"})]


class FakeFs:
    def __init__(self, files):
        self.files = files

    def read(self, path, offset, size):
        return self.files[path][offset:offset + size]


def run(files):
    errors: list[str] = []
    entries = [FileEntry(p, i, "file", len(d)) for i, (p, d) in enumerate(files.items())]
    return list(scan_journal(FakeFs(files), entries, errors)), errors


@pytest.mark.parametrize("compact", [False, True])
@pytest.mark.parametrize("compress", [None, "xz", "zstd"])
def test_layouts_and_compression(compact, compress):
    j = Journal(build(ENTRIES, compact, compress))
    es = list(j.entries())
    assert [e.realtime_us for e in es] == [T0, T0 + 1, T0 + 2] and j.errors == []
    assert es[0].fields["MESSAGE"] == SSH and es[2].fields["MESSAGE"] == b"x" * 3000
    assert es[1].boot_id == bytes(range(16)).hex() and es[1].seqnum == 2


def test_scan_classifies_auth_and_keeps_other_entries():
    path = "/var/log/journal/0123abcd/system.journal"
    arts, errors = run({path: build(ENTRIES, True, "zstd"), "/var/log/journal/x/user-1000.journal~": b"junk" * 100,
                        "/var/log/other.journal": build(ENTRIES)})
    assert [a.kind for a in arts] == ["auth_event", "auth_event", "journal_entry"] and len(errors) == 1
    ssh, sudo, cron = arts
    assert ssh.data["event"] == "ssh_login" and ssh.data["severity"] == "medium" and ssh.attack == ("T1078",)
    assert ssh.timestamp_ns == T0 * 1000 and ssh.data["pid"] == "42" and ssh.data["host"] == "web"
    assert sudo.data["command"] == "/usr/bin/id" and sudo.attack == ("T1548.003",)
    assert cron.data["comm"] == "cron" and len(cron.data["message"]) == 3000


def test_corruption_is_bounded():
    good = build(ENTRIES)
    with pytest.raises(JournalError):
        header(b"LPKSHHRX" + good[8:])
    with pytest.raises(JournalError):
        header(good[:8] + good[8:12] + struct.pack("<I", 1 << 20) + good[16:])
    bad_item = bytearray(good)
    first_entry = next(o for o in range(HSIZE, len(good), 8) if good[o] == 3)
    struct.pack_into("<Q", bad_item, first_entry + 64, 12345)  # item points nowhere
    j = Journal(bytes(bad_item))
    es = list(j.entries())
    assert len(es) == 3 and "SYSLOG_IDENTIFIER" not in es[0].fields and j.errors
    truncated = good[:-40]
    j = Journal(truncated)
    assert len(list(j.entries())) == 2 and j.errors


def test_mutations_only_raise_journal_error():
    import random

    good = build(ENTRIES, True, "zstd")
    rng = random.Random(7)
    for _ in range(500):
        data = bytearray(good)
        for _ in range(rng.randint(1, 6)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        try:
            list(Journal(bytes(data)).entries())
        except JournalError:
            pass


REMOTE = "/lib/systemd/systemd-journal-remote"


@pytest.mark.integration
@pytest.mark.parametrize("compact,algo", [("1", "ZSTD"), ("0", "LZ4"), ("0", "XZ")])
def test_files_written_by_systemd(tmp_path, compact, algo):
    if not os.path.exists(REMOTE) or not shutil.which("journalctl"):
        pytest.skip("systemd-journal-remote not installed")
    export = "".join(
        f"__REALTIME_TIMESTAMP={rt}\n__MONOTONIC_TIMESTAMP=5\n_BOOT_ID={'ab' * 16}\n"
        f"SYSLOG_IDENTIFIER={f['SYSLOG_IDENTIFIER'].decode() if 'SYSLOG_IDENTIFIER' in f else 'cron'}\n"
        f"MESSAGE={f['MESSAGE'].decode()}\n\n" for rt, f in ENTRIES)
    out = tmp_path / "remote.journal"
    env = {**os.environ, "SYSTEMD_JOURNAL_COMPACT": compact, "SYSTEMD_JOURNAL_COMPRESS": algo}
    subprocess.run([REMOTE, f"--output={out}", "-"], input=export.encode(), env=env, check=True, capture_output=True)
    head = subprocess.run(["journalctl", f"--file={out}", "--header"], capture_output=True, text=True).stdout
    assert f"COMPRESSED-{algo}" in head and ("COMPACT" in head) == (compact == "1")
    j = Journal(out.read_bytes())
    es = list(j.entries())
    assert [e.fields["MESSAGE"] for e in es] == [f["MESSAGE"] for _, f in ENTRIES] and j.errors == []
    assert [e.realtime_us for e in es] == [T0, T0 + 1, T0 + 2]


def test_cache_bytes_and_warning_count_are_bounded(monkeypatch):
    from analizator.artifacts import linux_journal_format as fmt

    monkeypatch.setattr(fmt, "CACHE_BYTES", 100)
    monkeypatch.setattr(fmt, "MAX_WARNINGS", 3)
    raw = build([(T0 + i, {"MESSAGE": bytes([65 + i]) * 60}) for i in range(10)])
    journal = Journal(raw)
    assert len(list(journal.entries())) == 10
    assert len(journal._cache) == 1 and journal._cache_bytes <= 100

    damaged = bytearray(raw)
    offset = HSIZE
    while offset < len(damaged):
        kind, _, size = journal._obj(offset)
        if kind == fmt.OBJ_ENTRY:
            struct.pack_into("<Q", damaged, offset + 64, 1)
        offset += (size + 7) & ~7
    journal = Journal(bytes(damaged))
    assert len(list(journal.entries())) == 10
    assert len(journal.errors) == 3 and journal.suppressed_errors == 7


@pytest.mark.parametrize("compact", [False, True])
def test_entry_past_old_item_and_byte_limits(compact):
    fields = {f"K{i}": b"A" * 2048 for i in range(4100)}
    fields["MESSAGE"] = b"tail"
    journal = Journal(build([(T0, fields)], compact))
    entry, = journal.entries()
    assert entry.fields == fields and not journal.errors


@pytest.mark.parametrize("compression", [None, "xz", "zstd"])
def test_full_message_across_transport_parts(compression):
    import json

    message = "ą" * (1 << 20) + "marker"
    raw = build([(T0, {"MESSAGE": message.encode()}), (T0 + 1, {"MESSAGE": b"next"})], True, compression)
    arts, errors = run({"/var/log/journal/x/a.journal": raw})
    assert not errors and arts[-1].data["message"] == "next"
    result = arts[0].data["message"]
    for part in arts[1:-1]:
        assert part.kind == "journal_field_part" and part.data["offset_chars"] == len(result)
        assert len(json.dumps(part.data)) < 512 * 1024
        result += part.data["text"]
    assert result == message


def test_scan_large_journal_uses_bounded_random_reads():
    path = "/var/log/journal/0123abcd/large.journal"
    body = build(ENTRIES)
    size = (512 << 20) + len(body)
    requests = []

    class SparseJournal:
        def read(self, name, offset, count):
            assert name == path and count <= 1 << 20
            requests.append((offset, count))
            return body[offset:offset + count].ljust(count, b"\0")

    errors = []
    actual = list(scan_journal(SparseJournal(), [FileEntry(path, 1, "file", size)], errors))
    assert len(actual) == len(ENTRIES) and not errors and requests
    assert sum(count for _, count in requests) < size
    assert actual[-1].data["message"] == "x" * 3000
