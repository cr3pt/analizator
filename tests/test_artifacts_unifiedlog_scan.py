# FILE: tests/test_artifacts_unifiedlog_scan.py
import struct

import tracev3_build as tb

from analizator.artifacts.macos_firehose import F_SUBSYSTEM
from analizator.artifacts.macos_logresolve import uuidtext_path
from analizator.contracts.types import FileEntry
from analizator.plugins.standard.macos_unifiedlog import scan_unifiedlog

MAIN = str(tb.MAIN).upper()


class FakeFs:
    def __init__(self, files: dict[str, bytes]) -> None:
        self.files = files

    def stat(self, path):
        if path not in self.files:
            raise FileNotFoundError(path)
        return FileEntry(path, 1, "file", len(self.files[path]))

    def read(self, path, offset, size):
        return self.files[path][offset:offset + size]


def _tracev3(n: int = 1) -> bytes:
    body = (struct.pack("<I", 0) + struct.pack("<H", 3) + bytes([0, 2]) + bytes([0x22, 4]) + struct.pack("<HH", 0, 5)
            + bytes([0x32, 4]) + struct.pack("<HH", 5, 2) + b"sshd\x00" + b"\xca\xfe")
    entries = b"".join(tb.log_entry(i, 10 + i, body, flags=F_SUBSYSTEM | 0x2, fmt_off=0x10, level=0x11)
                       for i in range(n))
    fh = tb.firehose(9, 8, 1000, entries)
    return tb.header() + tb.catalog(9, 8, 42, 0, {3: ("com.apple.sshd", "auth")}) + tb.chunkset(fh, compress=False)


def _run(files: dict[str, bytes], **kw):
    errors: list[str] = []
    entries = [FileEntry(p, i, "file", len(d)) for i, (p, d) in enumerate(files.items())]
    return list(scan_unifiedlog(FakeFs(files), entries, errors, **kw)), errors  # type: ignore[arg-type]


def test_diagnostics_layout_resolves_messages_with_timesync():
    files = {
        "/private/var/db/diagnostics/Persist/0000000000000001.tracev3": _tracev3(),
        "/private/var/db/diagnostics/timesync/0000000000000000.timesync": tb.timesync(1, 1, 0, [(0, 5 * 10**18)]),
        "/private/var/db/uuidtext/" + uuidtext_path(MAIN): tb.uuidtext([(0x10, b"login by %{public}s %P\x00")],
                                                                         "/usr/sbin/sshd"),
    }
    (a,), errors = _run(files)
    assert errors == [] and (a.module, a.kind) == ("macos.unifiedlog", "log_event")
    assert a.timestamp_ns == 5 * 10**18 + 1010
    d = a.data
    assert (d["message"], d["process"], d["level"], d["store"]) == ("login by sshd cafe", "/usr/sbin/sshd", "Fault", "Persist")
    assert (d["pid"], d["subsystem"], d["category"]) == (42, "com.apple.sshd", "auth")


def test_logarchive_without_strings_keeps_raw_arguments():
    (a,), errors = _run({"/cases/sys.logarchive/Special/0000000000000002.tracev3": _tracev3()})
    assert a.data["message"] is None and a.data["format_ref"] == "main_exe:0x10"
    assert a.data["args"] == ["sshd", "cafe"] and a.timestamp_ns == 1_700_000_000 * 10**9 + 10 * 125 // 3
    assert errors == []


def test_limits_and_damage_are_reported():
    files = {"/private/var/db/diagnostics/Persist/a.tracev3": _tracev3(3),
             "/private/var/db/diagnostics/Persist/b.tracev3": b"garbage" * 10,
             "/Users/x/notes.tracev3": _tracev3()}  # outside a log store: ignored
    arts, errors = _run(files, max_events=2)
    assert len(arts) == 2 and any("limit of 2 events" in e for e in errors)
    arts, errors = _run(files)
    assert len(arts) == 3 and any(e.startswith("/private/var/db/diagnostics/Persist/b.tracev3") for e in errors)


def test_timesync_past_old_limit_is_used_for_event_timestamp():
    # 48-byte boot + 16 MiB of valid sync records, then the relevant clock update.
    prefix = tb.timesync(1, 1, 0, [(0, 5 * 10**18)])
    final = tb.timesync(1, 1, 0, [(1000, 6 * 10**18)])[48:]
    clock = prefix[:48] + prefix[48:] * ((16 << 20) // 32) + final
    files = {
        "/var/db/diagnostics/Persist/a.tracev3": _tracev3(),
        "/var/db/diagnostics/timesync/a.timesync": clock,
    }
    (event,), errors = _run(files)
    assert event.timestamp_ns == 6 * 10**18 + 10
    assert errors == []


def test_incomplete_timesync_record_is_reported_by_path():
    path = "/var/db/diagnostics/timesync/unfinished.timesync"
    files = {
        "/var/db/diagnostics/Persist/a.tracev3": _tracev3(),
        path: tb.timesync(1, 1, 0, [(0, 5 * 10**18)])[:-1],
    }
    (event,), errors = _run(files)
    assert event.timestamp_ns is not None
    assert errors == [f"{path}: timesync: truncated record at 48"]


def test_unifiedlog_reports_unreadable_format_buffer_without_dropping_events(monkeypatch):
    from analizator.plugins.standard import macos_unifiedlog

    trace = "/var/db/diagnostics/Persist/a.tracev3"
    strings = "/var/db/uuidtext/" + uuidtext_path(MAIN)
    monkeypatch.setattr(macos_unifiedlog, "MAX_STRINGS_FILE", 8)
    events, errors = _run({trace: _tracev3(), strings: b"x" * 9})
    assert len(events) == 1 and events[0].data["message"] is None
    assert errors == [f"{strings}: format strings exceed the 8 byte buffer limit"]


def test_tracev3_continues_after_chunk_too_large_for_parser_buffer(monkeypatch):
    from analizator.artifacts import macos_tracev3

    a, b = tb.header(), tb.chunkset(b"", compress=False)
    payload = struct.pack("<IIQ", macos_tracev3.TAG_CHUNKSET, 0, 4096) + bytes(4096)
    monkeypatch.setattr(macos_tracev3, "MAX_CHUNK_BYTES", 2048)
    data = a + payload + _tracev3()[len(a):] + b
    events, errors = _run({"/var/db/diagnostics/Persist/trace.tracev3": data})
    assert len(events) == 1
    assert any("exceeds the chunk buffer; not decoded" in msg for msg in errors)
