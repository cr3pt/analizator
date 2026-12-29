import struct

import pytest

from analizator.contracts.types import FileEntry
from analizator.plugins.standard.signatures import check, identify, scan_signatures

PE = b"MZ" + bytes(58) + struct.pack("<I", 0x80) + bytes(4)
ELF = b"\x7fELF" + bytes(60)
MACHO64 = b"\xcf\xfa\xed\xfe" + bytes(60)
FAT = b"\xca\xfe\xba\xbe\x00\x00\x00\x02" + bytes(56)
JAVA = b"\xca\xfe\xba\xbe\x00\x00\x00\x37" + bytes(56)
PNG = b"\x89PNG\r\n\x1a\n" + bytes(56)
ZIP = b"PK\x03\x04" + bytes(60)
SQLITE = b"SQLite format 3\x00" + bytes(48)


@pytest.mark.parametrize(
    "header,name",
    [(PE, "pe"), (ELF, "elf"), (MACHO64, "macho"), (FAT, "macho-fat"), (JAVA, "java-class"),
     (PNG, "png"), (ZIP, "zip"), (SQLITE, "sqlite"), (b"#!/bin/sh\n", "script"),
     (bytes(4) + b"ftypisom" + bytes(52), "mp4")],
)
def test_identify(header, name):
    assert identify(header).name == name


def test_mz_without_pe_header_is_not_pe():
    assert identify(b"MZ is just text" + bytes(49)) is None


def test_executable_disguised_as_image_is_high():
    m = check("/Users/a/photo.jpg", MACHO64)
    assert (m.severity, m.detected, m.extension) == ("high", "macho", "jpg")
    assert check("/x/report.pdf", PE).severity == "high"
    assert check("/x/notes.txt", ELF).severity == "high"


def test_matching_extensions_are_clean():
    assert check("/a/p.PNG", PNG) is None
    assert check("/a/d.docx", ZIP) is None
    assert check("/a/app.jar", ZIP) is None
    assert check("/a/lib.dylib", MACHO64) is None
    assert check("/a/Contents/MacOS/app", MACHO64) is None


def test_generic_mismatch_is_medium():
    assert check("/a/pic.png", ZIP).severity == "medium"
    assert check("/a/pic.jpg", SQLITE).severity == "medium"


def test_lenient_signatures_ignore_unknown_extensions():
    assert check("/a/History.store", SQLITE) is None
    assert check("/a/x.cache", SQLITE) is None
    assert check("/a/thing.xyz", b"#!/bin/sh\n") is None
    assert check("/a/invoice.pdf", b"#!/bin/sh\n").severity == "high"


def test_unknown_content_with_strict_extension_is_info():
    m = check("/a/fake.png", b"just some text here")
    assert m.severity == "info" and m.detected == "unknown"
    assert check("/a/readme.txt", b"just some text here") is None


def test_no_extension_and_multi_dot():
    assert check("/a/README", PE) is None
    assert check("/a/archive.tar.gz", b"\x1f\x8b" + bytes(10)) is None
    assert check("/a/.hidden", PE) is None


class FakeFs:
    fs_type = "fake"

    def __init__(self, data):
        self.data = data

    def read(self, path, offset, size):
        if path not in self.data:
            raise FileNotFoundError(path)
        return self.data[path][offset : offset + size]


def test_scan_emits_artifacts_and_skips_noise():
    data = {"/a/evil.jpg": MACHO64, "/a/ok.png": PNG, "/a/odd.png": ZIP, "/a/gone.jpg": PE}
    entries = [
        FileEntry("/a/evil.jpg", 1, "file", 64, mtime_ns=5),
        FileEntry("/a/ok.png", 2, "file", 64),
        FileEntry("/a/odd.png", 3, "file", 64),
        FileEntry("/a/empty.jpg", 4, "file", 0),
        FileEntry("/a", 5, "dir", 0),
        FileEntry("/a/gone.jpg", 6, "file", 64, allocated=False),
        FileEntry("/a/missing.jpg", 7, "file", 64),
    ]
    errors = []
    arts = list(scan_signatures(FakeFs(data), entries, errors))
    assert [a.source_path for a in arts] == ["/a/evil.jpg", "/a/odd.png"]
    assert arts[0].attack == ("T1036.008",) and arts[0].timestamp_ns == 5
    assert arts[0].data["severity"] == "high" and arts[1].attack == ()
    assert errors == ["/a/missing.jpg: /a/missing.jpg"]


@pytest.mark.parametrize("data", [b"", b"ElfFile\0"])
def test_routed_header_short_read_is_not_a_negative(data):
    path = "/Security.evtx"
    errors = []
    entries = [FileEntry(path, 1, "file", 4096)]
    assert list(scan_signatures(FakeFs({path: data}), entries, errors, evtx=True, minidumps=True)) == []
    message = f"header read: expected 512 bytes, got {len(data)}"
    assert errors == [f"{path}: {message}", f"{path}: minidump: {message}", f"evtx: {path}: {message}"]


def test_small_file_with_full_prefix_does_not_warn():
    path = "/README.txt"
    data = b"hi"
    errors = []
    assert list(scan_signatures(FakeFs({path: data}), [FileEntry(path, 1, "file", len(data))], errors)) == []
    assert errors == []

@pytest.mark.parametrize("size", [0, 8, 31])
def test_standalone_minidump_short_read_is_not_a_negative(size):
    from analizator.plugins.standard.windows_minidump import scan_minidump

    path = "/candidate.dmp"
    errors = []
    entries = [FileEntry(path, 1, "file", 4096)]
    assert list(scan_minidump(FakeFs({path: b"M" * size}), entries, errors)) == []
    assert errors == [f"{path}: minidump: header read: expected 32 bytes, got {size}"]

def test_signature_history_reuses_type_already_computed_for_alert(monkeypatch):
    from analizator.plugins.standard import signatures
    from analizator.scan_history_trace import Trace, unpack

    path = "/picture.png"
    observed, inspected = [], []
    original = signatures.identify

    def identify_once(header):
        inspected.append(header)
        return original(header)

    monkeypatch.setattr(signatures, "identify", identify_once)
    trace = Trace(lambda value: observed.extend(unpack(value, frozenset({"signatures"}))))
    entry = FileEntry(path, 1, "file", len(ZIP))
    hit, = scan_signatures(FakeFs({path: ZIP}), [entry], trace=trace)
    trace.flush()
    assert inspected == [ZIP]
    assert hit.data["detected"] == observed[-1].file_type == "zip"
