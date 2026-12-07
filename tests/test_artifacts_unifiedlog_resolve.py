# FILE: tests/test_artifacts_unifiedlog_resolve.py
import struct
import uuid

import pytest
import tracev3_build as tb

from analizator.artifacts.macos_firehose import F_SUBSYSTEM, PRIVATE, FormatRef
from analizator.artifacts.macos_logformat import MISSING, format_message
from analizator.artifacts.macos_logresolve import (
    Strings,
    dsc_path,
    resolve,
    shared_cache_offset,
    uuidtext_path,
)
from analizator.artifacts.macos_tracev3 import Event, iter_events
from analizator.artifacts.macos_uuidtext import Dsc, UuidText

LIB = uuid.UUID("CCCCCCCC-0000-0000-0000-000000000003")
MAIN, DSC = str(tb.MAIN).upper(), str(tb.DSC).upper()


def _event(fmt: FormatRef, args=(), images=()) -> Event:
    return Event(0, 0, "log", "Default", 1, 0, 1, MAIN, DSC, None, None, fmt, tuple(args), tuple(images))


def _strings(files: dict[str, bytes]) -> tuple[Strings, list[str]]:
    calls: list[str] = []

    def load(path: str) -> bytes | None:
        calls.append(path)
        return files.get(path)
    return Strings(load), calls


def test_uuidtext_ranges_and_image_path():
    u = UuidText(tb.uuidtext([(100, b"first %d\x00second\x00"), (5000, b"third %s\x00")], "/usr/bin/agent"))
    assert u.format_string(100) == "first %d" and u.format_string(109) == "second"
    assert u.format_string(5000) == "third %s" and u.format_string(4000) is None
    assert u.image_path == "/usr/bin/agent"
    with pytest.raises(ValueError):
        UuidText(b"\x00" * 32)


@pytest.mark.parametrize("version", [1, 2])
def test_dsc_lookup_overlaps_and_fallback(version):
    d = Dsc(tb.dsc([(0x1000, 0, b"lib0 %d\x00pad\x00"), (0x1004, 1, b"lib1 overlap\x00"), (0x9000, 1, b"far %s\x00")],
                   [(tb.DSC, "/usr/lib/libA.dylib"), (LIB, "/usr/lib/libB.dylib")], version))
    hit = d.format_string(0x1000)
    assert hit and (hit.format_string, hit.library_path) == ("lib0 %d", "/usr/lib/libA.dylib")
    hit = d.format_string(0x1008)  # inside both ranges: the lower index (range 0) wins
    assert hit and hit.format_string == "pad"
    hit = d.format_string(0x9000)
    assert hit and (hit.format_string, hit.library_uuid) == ("far %s", str(LIB).upper())
    assert d.format_string(0x5000) is None and d.fallback_library() == ("/usr/lib/libA.dylib", DSC)


@pytest.mark.parametrize(("large", "lsc", "expected"), [
    (0, 0, 0x1000), (2, 4, (2 << 32) + 0x1000), (3, 4, (2 << 32) + 0x1000), (1, 0, 0x8000_0000 + 0x1000),
])
def test_shared_cache_offset_matches_mandiant_table(large, lsc, expected):
    assert shared_cache_offset(FormatRef("large_shared_cache", 0x1000, 0, large, lsc)) == expected


def test_format_message_conversions():
    fmt = ("%{public}s=%d %u %x %#x [%5d|%-3d|%03d] %.3s %{private}@ %{bool}d %{BOOL}d "
           "%{public,uuid_t}.16P %lld %% %c %{time_t}d %{errno}d %p %f")
    u = uuid.UUID("12345678-1234-1234-1234-1234567890AB")
    args = ("key", -5, -1, 255, 255, 42, 7, 9, "abcdef", PRIVATE, 1, 0, u.bytes, 1 << 40, 65, 0, 2, 4096,
            struct.unpack("<q", struct.pack("<d", 1.5))[0])
    assert format_message(fmt, args) == (
        "key=-5 4294967295 ff 0xff [   42|7  |009] abc <private> true NO "
        "12345678-1234-1234-1234-1234567890AB 1099511627776 % A 1970-01-01 00:00:00+0000 [2] 0x1000 1.500000")
    assert format_message("%s and %s", ("one",)) == "one and " + MISSING
    assert format_message("obj %@ data %P", (None, b"\x01\xff")) == "obj (null) data 01ff"


def test_resolve_main_exe_absolute_uuid_relative_and_dynamic():
    files = {
        uuidtext_path(MAIN): tb.uuidtext([(0x1234, b"agent %{public}s code %d\x00")], "/usr/bin/agent"),
        uuidtext_path(str(LIB)): tb.uuidtext([(0x40, b"lib says %s\x00")], "/usr/lib/libB.dylib"),
    }
    s, _ = _strings(files)
    r = resolve(_event(FormatRef("main_exe", 0x1234), ("hi", 3)), s)
    assert (r.message, r.process, r.library) == ("agent hi code 3", "/usr/bin/agent", "/usr/bin/agent")
    img = ((str(LIB).upper(), 0x7000_0000, 0x1000),)
    r = resolve(_event(FormatRef("absolute", 0x40, pc_id=0x7000_0010), ("x",), img), s)
    assert (r.message, r.library) == ("lib says x", "/usr/lib/libB.dylib")
    r = resolve(_event(FormatRef("uuid_relative", 0x40, uuid_relative=LIB.hex.upper()), ("y",)), s)
    assert r.message == "lib says y"
    r = resolve(_event(FormatRef("main_exe", 0x8000_0000 | 0x99), ("dyn",)), s)
    assert (r.format_string, r.message) == ("%s", "dyn")


def test_resolve_shared_cache_and_missing_files_are_cached():
    files = {dsc_path(DSC): tb.dsc([(0x2000, 0, b"cache %d\x00")], [(LIB, "/usr/lib/libC.dylib")])}
    s, calls = _strings(files)
    r = resolve(_event(FormatRef("shared_cache", 0x2000), (5,)), s)
    assert (r.message, r.library, r.process) == ("cache 5", "/usr/lib/libC.dylib", None)
    r = resolve(_event(FormatRef("shared_cache", 0x3000), (5,)), s)
    assert (r.message, r.library) == (None, "/usr/lib/libC.dylib")
    assert calls.count(uuidtext_path(MAIN)) == 1 and calls.count(dsc_path(DSC)) == 1


def test_resolve_event_from_tracev3_file():
    body = (struct.pack("<I", 0) + struct.pack("<H", 3) + bytes([0, 2]) + bytes([0x22, 4]) + struct.pack("<HH", 0, 3)
            + bytes([0x00, 4]) + struct.pack("<i", 7) + b"ok\x00")
    fh = tb.firehose(9, 8, 1000, tb.log_entry(1, 1, body, flags=F_SUBSYSTEM | 0x2, fmt_off=0x10))
    data = tb.header() + tb.catalog(9, 8, 1, 0, {3: ("com.example", "c")}) + tb.chunkset(fh, compress=False)
    s, _ = _strings({uuidtext_path(MAIN): tb.uuidtext([(0x10, b"status %{public}s/%d\x00")], "/usr/bin/x")})
    (ev,) = list(iter_events(data))
    assert resolve(ev, s).message == "status ok/7"
