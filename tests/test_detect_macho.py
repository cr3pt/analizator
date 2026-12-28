# FILE: tests/test_detect_macho.py
import random
import struct

import pytest
from macho_build import (
    ARM64,
    DYLIB,
    OBJECT,
    X86_64,
    code_directory,
    fat,
    signature,
    superblob,
    thin,
)

from analizator.contracts.types import FileEntry
from analizator.detect.codesign import SignatureError, parse_signature
from analizator.detect.macho import MachOError, kind, parse
from analizator.plugins.standard.macho_scan import scan_macho, system_path

DISABLE_LV = "com.apple.security.cs.disable-library-validation"


class FakeFs:
    fs_type = "fake"

    def __init__(self, files):
        self.files = files

    def read(self, path, offset, size):
        return self.files[path][offset : offset + size]


def reader(data):
    return lambda off, n: data[off : off + n]


def run(files):
    entries = [FileEntry(p, i, "file", len(b), mtime_ns=7) for i, (p, b) in enumerate(files.items())]
    errors = []
    arts = list(scan_macho(FakeFs(files), entries, errors))
    return {a.source_path: a for a in arts}, errors


def test_thin_parse_reads_header_dylibs_and_signature():
    data = thin(signature(), extra=[])
    (s,) = parse(reader(data), len(data))
    assert (s.arch, s.filetype, s.offset) == ("arm64", "execute", 0)
    assert s.dylibs == [("load", "/usr/lib/libSystem.B.dylib")] and s.signature is not None
    sig = parse_signature(data[s.signature[0] : sum(s.signature)])
    assert (sig.identifier, sig.team_id, sig.flags, sig.hash_type) == (
        "com.test.app", "ABCDE12345", ["runtime"], "sha256")


def test_fat_parse_and_arm64e():
    data = fat(thin(signature()), thin(None, cputype=ARM64, subtype=2), thin(signature(), cputype=X86_64))
    slices = parse(reader(data), len(data))
    assert [s.arch for s in slices] == ["arm64", "arm64e", "x86_64"]
    assert [s.offset for s in slices] == [4096, 8192, 12288]
    assert [s.signature is None for s in slices] == [False, True, False]


@pytest.mark.parametrize("head,expected", [
    (b"\xcf\xfa\xed\xfe" + bytes(4), "thin"), (b"\xfe\xed\xfa\xce" + bytes(4), "thin"),
    (b"\xca\xfe\xba\xbe\x00\x00\x00\x02", "fat"), (b"\xca\xfe\xba\xbe\x00\x00\x00\x34", None),
    (b"\x7fELF\x02\x01\x01\x00", None), (b"", None),
])
def test_kind_separates_fat_from_java(head, expected):
    assert kind(head) == expected


def test_code_directory_v20500_runtime_field_and_entitlements():
    sig = parse_signature(signature(flags=0, version=0x20500, runtime=0x0D0000,
                                    ents={DISABLE_LV: True, "com.apple.security.app-sandbox": True},
                                    signer=b"..Developer ID Application: Evil Corp (ABCDE12345)\x00.."))
    assert sig.flags == ["runtime"] and sig.risky_entitlements == [DISABLE_LV]
    assert sig.signer_hint == "Developer ID Application: Evil Corp (ABCDE12345)"
    assert sig.cms_size > 0 and not sig.ticket


def test_ticket_slot_detected():
    blob = superblob([(0, code_directory()), (0x10002, b"\xfa\xde\x0c\x01" + bytes(4))])
    assert parse_signature(blob).ticket


@pytest.mark.parametrize("blob,msg", [
    (b"", "out of bounds"), (struct.pack(">III", 0xFADE0CC0, 12, 0), "blob count"),
    (struct.pack(">IIIII", 0xFADE0CC0, 20, 1, 0, 400), "out of bounds"),
    (superblob([(5, b"\xfa\xde\x71\x71" + struct.pack(">I", 8))]), "no CodeDirectory"),
])
def test_signature_errors(blob, msg):
    with pytest.raises(SignatureError, match=msg):
        parse_signature(blob)


def test_scan_severities_by_location_and_signature():
    adhoc = signature(flags=0x2 | 0x20000)
    files = {
        "/Users/a/Downloads/x": thin(None),                       # unsigned, suspicious -> high
        "/usr/bin/evil": thin(adhoc),                              # adhoc in SIP path -> high
        "/usr/bin/ok": thin(signature(flags=0)),                   # signed system -> skipped
        "/opt/tool": thin(adhoc),                                  # adhoc elsewhere -> info inventory
        "/Applications/A.app/Contents/MacOS/A": thin(signature()),  # signed + runtime -> info
        "/Applications/A.app/Contents/Frameworks/l.dylib": thin(signature(), filetype=DYLIB),
        "/opt/lib.o": thin(None, filetype=OBJECT),                 # objects are never signed
        "/tmp/plug": thin(signature(ents={DISABLE_LV: True})),
        "/opt/stack": thin(signature(), flags=0x20000),
        "/notes.txt": b"\xcf\xfa\xed\xfe" + b"\xff" * 40,
    }
    arts, errors = run(files)
    sev = {p: a.data["severity"] for p, a in arts.items()}
    assert sev == {"/Users/a/Downloads/x": "high", "/usr/bin/evil": "high", "/opt/tool": "info",
                   "/Applications/A.app/Contents/MacOS/A": "info", "/tmp/plug": "high",
                   "/opt/stack": "medium", "/notes.txt": "medium"}
    assert arts["/Users/a/Downloads/x"].data["reasons"] == ["unsigned"]
    assert arts["/opt/tool"].data["reasons"] == ["adhoc", "no_hardened_runtime"]
    assert arts["/tmp/plug"].attack == ("T1574.004",) and arts["/notes.txt"].kind == "macho_malformed"
    assert errors == []


def test_fat_with_one_unsigned_slice_is_unsigned():
    arts, _ = run({"/Users/Shared/u": fat(thin(signature()), thin(None, cputype=X86_64))})
    a = arts["/Users/Shared/u"]
    assert a.data["reasons"][0] == "unsigned" and a.data["severity"] == "high"
    assert [s["arch"] for s in a.data["slices"]] == ["arm64", "x86_64"]


def test_system_path_handles_private_prefix():
    assert system_path("/private/var/../System/x") is False  # no normalisation: literal prefixes only
    assert system_path("/System/Library/x") and not system_path("/usr/local/bin/x")


def test_mutation_fuzz_never_raises_unexpected():
    rng = random.Random(1234)
    base = fat(thin(signature(ents={"a": True}, signer=b"Apple Development: x")), thin(None, cputype=X86_64))
    for _ in range(3000):
        data = bytearray(base)
        for _ in range(rng.randint(1, 8)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        if rng.random() < 0.2:
            data = data[: rng.randrange(8, len(data))]
        try:
            for s in parse(reader(bytes(data)), len(data)):
                if s.signature:
                    try:
                        parse_signature(bytes(data[s.offset + s.signature[0] :][: s.signature[1]]))
                    except SignatureError:
                        pass
        except MachOError:
            pass
        run({"/tmp/f": bytes(data)})


def test_bundle_ticket_presence():
    exe = "/Applications/A.app/Contents/MacOS/A"
    arts, _ = run({exe: thin(signature()), "/Applications/A.app/Contents/CodeResources": b"s8chTICKET"})
    assert arts[exe].data["bundle_ticket"] is True
    arts, _ = run({exe: thin(signature()), "/Applications/A.app/Contents/CodeResources": b"<?xml ..."})
    assert arts[exe].data["bundle_ticket"] is False
    arts, _ = run({exe: thin(signature()), "/opt/tool": thin(signature())})
    assert arts[exe].data["bundle_ticket"] is False and "bundle_ticket" not in arts["/opt/tool"].data
