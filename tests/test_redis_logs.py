import bz2
import gzip

import pytest

from analizator.contracts.types import FileEntry
from analizator.plugins.standard import redis_logs

ROW = b"35:M 31 Jan 2024 11:10:02.103 * Ready to accept connections; token=secret\n"


class Memory:
    def __init__(self, content):
        self.content = content
        self.reads = []

    def read(self, path, offset, length):
        self.reads.append((path, offset, length))
        return self.content[offset:offset + length]


@pytest.mark.parametrize(("path", "encode"), [
    ("/var/log/redis/redis-server.log", bytes),
    ("/var/log/redis/redis-server.log.1.gz", gzip.compress),
    ("/opt/homebrew/var/log/redis.log-20240131.bz2", bz2.compress),
])
def test_file_logs_preserve_uncertain_time_and_drop_message(path, encode):
    data = encode(ROW)
    fs, errors = Memory(data), []
    entry = FileEntry(path, 1, "file", len(data))
    assert redis_logs.is_redis_log(entry)
    artifact, = redis_logs.scan(fs, [entry], errors)
    assert (artifact.module, artifact.kind, artifact.source_path, artifact.timestamp_ns) == (
        "server.redis", "redis_event", path, None,
    )
    assert artifact.data == {"line": 1, "pid": 35, "role": "primary", "server_level": "notice",
                             "event": "ready", "source_time": "2024-01-31T11:10:02.103",
                             "timestamp_basis": "unknown_zone", "severity": "info"}
    assert "secret" not in str(artifact) and not errors


def test_sentinel_and_replica_redaction():
    data = (b"31:X 01 Dec 2024 01:22:03.999 # +switch-master production-secret 192.0.2.1 6379\n"
            b"41:S 01 Dec 2024 01:22:04.000 - Connecting to MASTER 192.0.2.1:6379\n"
            b"43:C 01 Dec 2024 01:22:05.001 . arbitrary-path\n"
            b"43:M 31 Feb 2024 01:22:05.001 . impossible-date\n")
    errors = []
    got = list(redis_logs.scan(Memory(data),
                              [FileEntry("/var/log/redis/redis-sentinel.log", 2, "file", len(data))], errors))
    assert [(a.data["role"], a.data["event"], a.data["server_level"]) for a in got] == [
        ("sentinel", "sentinel_failover", "warning"), ("replica", "replication", "verbose"),
        ("child", "log", "debug"),
    ]
    assert "secret" not in str(got) and "192.0.2.1" not in str(got) and not errors


def test_skip_outside_path_and_invalid_candidates_without_reading():
    fs = Memory(ROW)
    entries = [
        FileEntry("/tmp/redis-server.log", 1, "file", len(ROW)),
        FileEntry("/var/log/redis/redis-server.log", 2, "symlink", len(ROW)),
        FileEntry("/var/log/redis/redis-server.log", 3, "file", len(ROW), False),
        FileEntry("/var/log/redis/redis-server.log.old.gz", 4, "file", len(ROW)),
    ]
    assert not list(redis_logs.scan(fs, entries, []))
    assert not fs.reads


def test_event_limit_and_bad_structure():
    path = "/var/log/redis/redis.log"
    errors = []
    bad = b"made-up file with credential\n"
    assert not list(redis_logs.scan(Memory(bad), [FileEntry(path, 1, "file", len(bad))], errors))
    assert "no supported Redis log records" in errors[0] and "credential" not in str(errors)


def test_event_limit(monkeypatch):
    monkeypatch.setattr(redis_logs, "MAX_EVENTS_PER_FILE", 1)
    data = ROW * 2
    errors = []
    assert len(list(redis_logs.scan(Memory(data),
                                    [FileEntry("/var/log/redis/redis.log", 1, "file", len(data))], errors))) == 1
    assert errors == ["/var/log/redis/redis.log: Redis log event limit reached"]
