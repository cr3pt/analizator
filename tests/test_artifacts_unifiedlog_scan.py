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
