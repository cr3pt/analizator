"""Recognize source-declared Sysmon after reading binary EVTX, including renamed logs."""
import struct
from types import SimpleNamespace

import pytest

from analizator.artifacts.evtx_file import CHUNK, CHUNK_MAGIC, FILE_MAGIC, HEADER, RECORD_MAGIC
from analizator.contracts.types import FileEntry
from analizator.detect.sigma_windows import to_fields
from analizator.plugins.standard.windows_evtx import scan_evtx_file, sysmon_context
from tests.test_multihost_case import FILETIME_EPOCH, BinXml

CHANNEL = "Microsoft-Windows-Sysmon/Operational"
PROVIDER = "Microsoft-Windows-Sysmon"
GUID = "{539BB68A-379F-43E3-9A79-266E25C38067}"


def _evtx(*rows):
    chunk = bytearray(CHUNK)
    chunk[:8] = CHUNK_MAGIC
    offset = 512
    for rid, (channel, provider, event_id, fields) in enumerate(rows, 1):
        doc = BinXml(offset + 24)
        doc.start("Event")
        doc.start("System")
        doc.start("Provider", data_name=provider)
        doc.end()
        for key, value in (("EventID", str(event_id)), ("EventRecordID", str(rid)), ("Channel", channel),
                           ("Computer", "SYNTHETIC-LAB")):
            doc.leaf(key, value)
        doc.end()
        doc.start("EventData")
        for key, value in fields.items():
            doc.leaf("Data", value, data_name=key)
        doc.end()
        doc.end()
        doc.buf.append(0)
        size = (24 + len(doc.buf) + 4 + 7) & ~7
        written = FILETIME_EPOCH + 1_800_000_000 * 10**7 + rid
        struct.pack_into("<4sIQQ", chunk, offset, RECORD_MAGIC, size, rid, written)
        chunk[offset + 24:offset + 24 + len(doc.buf)] = doc.buf
        struct.pack_into("<I", chunk, offset + size - 4, size)
        offset += size
    struct.pack_into("<I", chunk, 48, offset)
    header = bytearray(FILE_MAGIC.ljust(HEADER, b"\0"))
    struct.pack_into("<I4H", header, 32, 128, 1, 3, HEADER, 1)
    return bytes(header) + bytes(chunk)


@pytest.mark.parametrize("renamed", [False, True])
def test_evtx_sysmon_uses_event_source_not_filename_and_preserves_original(renamed):
    process = {"ProcessGuid": GUID, "ProcessId": "3840", "Image": r"C:\Tools\tool.exe",
               "ParentProcessId": "452", "ParentImage": r"C:\Tools\launcher.exe",
               "CommandLine": "private example command with user arguments"}
    file_create = {"ProcessGUID": GUID, "ProcessID": "3840", "Image": r"C:\Tools\tool.exe",
                   "TargetFilename": r"C:\Somewhere\report.txt"}
    sample = _evtx(
        (CHANNEL, PROVIDER, 1, process),
        (CHANNEL.lower(), PROVIDER.lower(), 11, file_create),
        (CHANNEL, "Unrelated-Provider", 1, process),
        ("System", PROVIDER, 1, process),
    )
    path = "/renamed.jpg" if renamed else "/Sysmon.evtx"
    fs = SimpleNamespace(read=lambda name, off, size: sample[off:off + size])
    errors = []
    got = list(scan_evtx_file(fs, FileEntry(path, 87, "file", len(sample)), errors,
                              discovered=renamed, header=sample[:128], discovery="standard_header"))
    assert not errors and len(got) == 4
    first, second, unrelated_provider, unrelated_channel = got
    assert (first.module, first.kind, first.source_path, first.data["source_inode"], first.data["record_id"]) == (
        "windows.evtx", "evtx_event", path, 87, 1)
    assert first.timestamp_ns is not None
    assert first.data["record_offset"] < second.data["record_offset"]
    assert first.data["fields"] == process and second.data["fields"] == file_create
    assert first.data["sysmon"] == {
        "event": "process_create", "process_guid": GUID[1:-1].lower(), "process_id": 3840,
        "image_name": "tool.exe", "parent_process_id": 452, "parent_image_name": "launcher.exe",
    }
    assert second.data["sysmon"] == {
        "event": "file_create", "process_guid": GUID[1:-1].lower(), "process_id": 3840,
        "image_name": "tool.exe", "target_name": "report.txt",
    }
    assert first.data["severity"] == second.data["severity"] == "info" and not first.attack
    assert all("sysmon" not in a.data for a in (unrelated_provider, unrelated_channel))
    service, category, fields = to_fields(first.data)
    assert "sysmon" in service and "process_creation" in category
    assert fields["CommandLine"] == process["CommandLine"]


def test_unsafe_or_invalid_secondary_fields_do_not_enter_the_summary():
    ev = {"channel": CHANNEL, "provider": PROVIDER, "event_id": 11,
          "fields": {"ProcessGuid": "fake", "ProcessId": "4294967296",
                     "Image": "https://example.invalid/anything", "TargetFilename": "secret\x1b.txt",
                     "CommandLine": "sensitive argument"}}
    assert sysmon_context(ev) == {"event": "file_create"}
    ev["event_id"] = 240
    assert sysmon_context(ev) == {"event": "other"}
    ev["event_id"] = True
    assert sysmon_context(ev) is None
