"""Standard service log plugins share the existing scan CLI, scope and case output."""
import json
from contextlib import closing, nullcontext
from types import SimpleNamespace

import pytest

from analizator import commands_fs
from analizator.casedb import CaseDB
from analizator.cli import main
from analizator.contracts.types import FileEntry, Partition
from analizator.fsbackend import InProcessFs
from analizator.scan_priority import SHARDABLE
from analizator.scan_scope import Scope, detector_group, mismatches
from analizator.worker.tasks.scan_index import candidate

FILES = {
    "/inetpub/logs/LogFiles/W3SVC1/u_ex261228.log":
        b"#Fields: date time cs-uri-stem sc-status cs-uri-query\n"
        b"2026-12-28 08:15:00 /landing 200 id=private-test-value\n",
    "/Apache24/logs/access.log":
        b'192.0.2.1 - - [28/Dec/2026:09:15:01 +0100] "GET /home?id=private-test-value HTTP/1.1" 200 10\n',
    "/nginx-1.28.0/logs/error.log":
        b"2026/12/28 10:15:03 [warn] 15#15: *27 private-test-value\n",
    "/Program Files/Microsoft/Exchange Server/V15/TransportRoles/Logs/MessageTracking/MSGTRK20261228-1.LOG":
        b"#Fields: event-id,date-time,message-subject,source\n"
        b"RECEIVE,2026-12-28T08:15:02Z,private-test-value,SMTP\n",
    "/var/log/postgresql/postgresql-18-main.log":
        b'2026-12-28 08:15:12.123 UTC [123] user@db FATAL:  password authentication failed for user "private-test-value"\n',
    "/var/log/redis/redis-server.log":
        b"123:M 28 Dec 2026 08:15:00.123 * Ready to accept connections private-test-value\n",
    "/ProgramData/ssh/logs/sshd.log":
        b"2624 2026-12-28 08:15:00.123 Accepted publickey for test from 192.0.2.1 port 2202 ssh2: private-test-value\n",
}
DETECTORS = ["iis", "apache", "nginx", "exchange", "postgresql", "redis", "ssh"]


def test_scan_produces_standard_server_sources_and_preserves_known_clock_basis(tmp_path, monkeypatch, capsys):
    def walk():
        for inode, (path, data) in enumerate(FILES.items(), 1):
            yield FileEntry(path, inode, "file", len(data))

    def read(path, offset, length):
        return FILES[path][offset:offset + length]

    fs = InProcessFs(SimpleNamespace(fs_type="ntfs", walk=walk, read=read))
    part = Partition(0, 0, 16384, "none", "")
    img = tmp_path / "synthetic.raw"
    img.write_bytes(b"fixture")
    case = tmp_path / "case.noindex"
    monkeypatch.setattr(commands_fs, "opened", lambda _: nullcontext((object(), fs, part)))
    excluded = [f"--no-{name}" for _, name in commands_fs.SCAN_DETECTORS if name not in DETECTORS]
    assert main(["scan", str(img), "--case", str(case), "--json", "--progress", *excluded]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "complete" and report["artifacts"] == {d: 1 for d in DETECTORS}
    with closing(CaseDB(str(case / "case.db"), readonly=True)) as db:
        records = {row["module"]: row for row in db.artifacts()}
    assert set(records) == {f"server.{d}" for d in DETECTORS}
    assert "private-test-value" not in repr(records)
    assert records["server.nginx"]["timestamp_ns"] is None
    assert records["server.nginx"]["data"]["source_time"] == "2026-12-28T10:15:03"
    assert records["server.iis"]["timestamp_ns"] is not None
    assert records["server.apache"]["timestamp_ns"] is not None
    assert records["server.exchange"]["timestamp_ns"] is not None
    assert records["server.postgresql"]["timestamp_ns"] is not None
    assert records["server.redis"]["timestamp_ns"] is None
    assert records["server.ssh"]["timestamp_ns"] is None


@pytest.mark.parametrize("detector,path", list(zip(DETECTORS, FILES, strict=True)))
def test_parallel_candidate_uses_the_same_exact_paths(detector, path):
    assert detector in SHARDABLE and candidate(detector)(FileEntry(path, 1, "file", 100))
    assert not candidate(detector)(FileEntry(path, 1, "file", 100, False))
    assert not any(candidate(other)(FileEntry(path, 1, "file", 100)) for other in DETECTORS if other != detector)
    assert detector_group(detector) == "servers"


def test_server_plugins_have_correct_platform_eligibility():
    assert mismatches(Scope("linux", "ext4"), DETECTORS) == [("iis", "windows"), ("exchange", "windows")]
    assert mismatches(Scope("windows", "ntfs"), DETECTORS) == [("redis", "servers")]
