"""Decode separate synthetic EVTX files, scan them into one case, and run offline correlation."""
import hashlib
import json
import struct
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

from analizator import commands_fs
from analizator.artifacts.evtx_file import CHUNK, CHUNK_MAGIC, FILE_MAGIC, HEADER, RECORD_MAGIC
from analizator.audit import verify
from analizator.casedb import CaseDB
from analizator.cli import main
from analizator.commands import Case
from analizator.contracts.types import FileEntry, ImageInfo, Partition
from analizator.fsbackend import InProcessFs
from analizator.gui.casedata import CaseView, registered_evtx_evidence

LOG = "/Windows/System32/winevt/Logs/Security.evtx"
GUID = "{539BB68A-379F-43E3-9A79-266E25C38067}"
EPOCH = 1_800_000_000  # Unix seconds, fixed for this fixture
FILETIME_EPOCH = 116_444_736_000_000_000


class BinXml:
    """Minimal inline-name, text-token writer for positive reader fixtures."""

    def __init__(self, base: int) -> None:
        self.base = base
        self.buf = bytearray(b"\x0f\x01\x01\x00")

    def _name(self, value: str) -> None:
        raw = value.encode("utf-16-le")
        self.buf.extend(struct.pack("<IIHH", self.base + len(self.buf) + 4, 0, 0, len(raw) // 2))
        self.buf.extend(raw + b"\0\0")

    def _text(self, value: str) -> None:
        raw = value.encode("utf-16-le")
        self.buf.extend(struct.pack("<BBH", 5, 1, len(raw) // 2) + raw)

    def start(self, name: str, *, data_name: str | None = None) -> None:
        start = len(self.buf)
        self.buf.extend(struct.pack("<BHI", 0x41 if data_name else 1, 0, 0))
        self._name(name)
        if data_name:
            attrs = len(self.buf)
            self.buf.extend(bytes(4) + b"\x06")
            self._name("Name")
            self._text(data_name)
            struct.pack_into("<I", self.buf, attrs, len(self.buf) - attrs - 4)
        struct.pack_into("<I", self.buf, start + 3, len(self.buf) - start - 7)
        self.buf.append(2)

    def end(self) -> None:
        self.buf.append(4)

    def leaf(self, key: str, text: str, *, data_name: str | None = None) -> None:
        self.start(key, data_name=data_name)
        self._text(text)
        self.end()


def _security_evtx(host: str, rows: list[tuple[int, int, dict[str, str]]]) -> bytes:
    return fixture_evtx(host, "Security", 1, [((EPOCH + seconds) * 10**7, eid, fields)
                                               for seconds, eid, fields in rows])


def fixture_evtx(host: str, channel: str, first_record: int, rows: list[tuple[int, int, dict[str, str]]]) -> bytes:
    """Write synthetic EVTX with Unix timestamps specified in 100 ns units."""
    chunk = bytearray(CHUNK)
    chunk[:8] = CHUNK_MAGIC
    offset = 512
    for rid, (ticks, eid, fields) in enumerate(rows, first_record):
        doc = BinXml(offset + 24)
        doc.start("Event")
        doc.start("System")
        for key, value in (("EventID", str(eid)), ("EventRecordID", str(rid)), ("Channel", channel),
                           ("Computer", host)):
            doc.leaf(key, value)
        doc.end()
        doc.start("EventData")
        for key, value in fields.items():
            doc.leaf("Data", value, data_name=key)
        doc.end()
        doc.end()
        doc.buf.append(0)
        size = (24 + len(doc.buf) + 4 + 7) & ~7
        written = FILETIME_EPOCH + ticks
        struct.pack_into("<4sIQQ", chunk, offset, RECORD_MAGIC, size, rid, written)
        chunk[offset + 24:offset + 24 + len(doc.buf)] = doc.buf
        struct.pack_into("<I", chunk, offset + size - 4, size)
        offset += size
    struct.pack_into("<I", chunk, 48, offset)
    return FILE_MAGIC.ljust(HEADER, b"\0") + bytes(chunk)


def _records(ambiguous: bool) -> dict[str, bytes]:
    origin = {"TargetDomainName": "LAB", "TargetUserName": "alex", "TargetLogonId": "0x12",
              "LogonType": "10", "IpAddress": "192.0.2.4"}
    credentials = {"SubjectDomainName": "lab", "SubjectUserName": "alex", "SubjectLogonId": "0x0012",
                   "TargetDomainName": "LAB", "TargetUserName": "bill", "TargetServerName": "files",
                   "TargetLogonGuid": GUID}
    target = {"TargetDomainName": "Lab", "TargetUserName": "bill", "TargetLogonId": "0x122",
              "LogonType": "3", "IpAddress": "192.0.2.9", "LogonGuid": GUID.strip("{}").lower()}
    # Import order deliberately differs from time order. FS paths, inodes and record IDs repeat.
    out = {
        "files": _security_evtx("FILES", [(3, 4624, target)]),
        "other": _security_evtx("other", [(3, 4624, target)]),
        "jump": _security_evtx("jump", [(1, 4624, origin), (2, 4648, credentials), (4, 4634, origin)]),
    }
    if ambiguous:
        out["jump2"] = _security_evtx("jump2", [(1, 4624, origin), (2, 4648, credentials)])
    return out


class FixtureVolume:
    """Test-only filesystem over a generated Security.evtx file."""

    fs_type = "ntfs"

    def __init__(self, path: str) -> None:
        file = Path(path)
        self.data = file.read_bytes()
        self.log = LOG.rsplit("/", 1)[0] + "/" + file.name if file.suffix == ".evtx" else LOG

    def walk(self, path: str = "/") -> Iterator[FileEntry]:
        yield FileEntry(self.log, 12, "file", len(self.data))

    def read(self, path: str, offset: int, length: int) -> bytes:
        assert path == self.log
        return self.data[offset:offset + length]


@contextmanager
def _fixture_backend(args):
    volume = FixtureVolume(args.image)
    yield None, InProcessFs(volume), Partition(0, 0, len(volume.data), "none", "")


@pytest.mark.parametrize(("ambiguous", "target_outside"), [(False, False), (True, False), (False, True)],
                         ids=["unique-source", "ambiguous-sources", "target-outside-declared-range"])
def test_correlate_multihost_case(tmp_path, capsys, monkeypatch, ambiguous, target_outside):
    # Use the normal scan/finalization path and real EVTX parser, with test-only filesystem I/O.
    # This is not a test of the host sandbox or of real Windows telemetry.
    monkeypatch.setattr(commands_fs, "opened", _fixture_backend)
    monkeypatch.setattr(commands_fs, "USE_WORKER", False)
    paths = {}
    digests = {}
    for host, data in _records(ambiguous).items():
        if target_outside and host == "files":
            # Keep the target event readable, but outside a valid one-chunk header.
            header = bytearray(data[:HEADER])
            struct.pack_into("<I4H", header, 32, 128, 1, 3, HEADER, 1)
            struct.pack_into("<I", header, 120, 1)
            data = bytes(header) + CHUNK_MAGIC.ljust(CHUNK, b"\0") + data[HEADER:]
        source = tmp_path / host / "Security.evtx"
        source.parent.mkdir()
        source.write_bytes(data)
        paths[host] = source
        digests[source] = hashlib.sha256(data).digest()
    case = tmp_path / "multihost.noindex"
    setup = Case(str(case), "synthetic examiner", False)
    try:
        registered = {host: setup.db.add_evidence(ImageInfo(str(path), path.stat().st_size, "raw"))
                      for host, path in paths.items()}
        other = paths["other"]
        setup.db.add_evidence(ImageInfo(str(other), other.stat().st_size, "raw"))
    finally:
        setup.close()
    flags = [f"--no-{name}" for _, name in commands_fs.SCAN_DETECTORS if name != "evtx"]
    expected = {"files": 1, "other": 1, "jump": 3, "jump2": 2}

    def scan(host, *extra):
        assert main(["scan", str(paths[host]), "--case", str(case), "--json", *flags, *extra]) == 0
        output = capsys.readouterr()
        result = json.loads(output.out)
        assert result["status"] == "complete", output.err
        assert result["artifacts"] == {"evtx": expected[host]}

    for host in paths:
        scan(host)
    scan("jump", "--rescan")
    scan("files", "--rescan")

    db = CaseDB(str(case / "case.db"))
    try:
        # Keep the original artefacts including both rescans, but deduplicate only same-source EVTX for rules.
        assert len(db.artifacts("evtx_event")) == sum(expected[host] for host in paths) + 4
        events = list(db.iter_evtx())
    finally:
        db.close()
    assert len(events) == sum(expected[host] for host in paths)
    refs = {(r["data"]["computer"].lower(), r["data"]["record_id"]): r for r in events}
    assert len({r["data"]["scan_source"] for r in events}) == len(paths)
    view = CaseView(str(case))
    gui = {row["id"]: row for row in view.artifacts()}
    for (host, _), record in refs.items():
        linked = registered_evtx_evidence(gui[record["id"]], view.evidence())
        if host == "other":
            assert linked is None  # Two registrations, never select the newest by guess.
        else:
            assert linked is not None and linked.id == registered[host] and linked.path == str(paths[host])
            assert str(paths[host]) not in gui[record["id"]]["detail"]

    target = refs["files", 1]
    assert target["data"]["record_offset"] == refs["other", 1]["data"]["record_offset"] + CHUNK * target_outside
    assert target["data"]["recovered"] is target_outside
    if target_outside:
        assert target["data"]["recovery_basis"] == "outside_declared_chunks"
        assert gui[target["id"]]["evtx_record_status"]
    assert refs["files", 1]["timestamp_ns"] == refs["other", 1]["timestamp_ns"]
    assert refs["files", 1]["source_path"] == refs["other", 1]["source_path"] == LOG
    if ambiguous:
        assert refs["jump", 2]["data"]["record_offset"] == refs["jump2", 2]["data"]["record_offset"]

    argv = ["correlate", "--case", str(case), "--window", "3", "--json"]
    assert main(argv) == 0
    summary = json.loads(capsys.readouterr().out)
    expected_ids = [refs["jump", 1]["id"], refs["jump", 2]["id"], refs["files", 1]["id"]]
    if ambiguous or target_outside:
        assert summary["findings"] == [] and summary["stored"] == 0
    else:
        hit, = summary["findings"]
        assert hit["rule"] == "possible_lateral_movement"
        assert (hit["source_computer"], hit["computer"], hit["artifact_ids"]) == ("jump", "files", expected_ids)
        assert summary["stored"] == 1
    assert summary["sessions_stored"] == 1 and summary["audit_ok"]

    assert main(argv) == 0
    again = json.loads(capsys.readouterr().out)
    assert again["findings"] == summary["findings"] and again["stored"] == again["sessions_stored"] == 0
    assert verify(str(case / "audit.jsonl")).ok
    assert all(hashlib.sha256(path.read_bytes()).digest() == expected_hash for path, expected_hash in digests.items())
