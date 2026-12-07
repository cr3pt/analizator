# FILE: tests/test_artifacts_unifiedlog.py
import struct
from collections import Counter

import pytest
import tracev3_build as tb

from analizator.artifacts import lz4block, macos_timesync
from analizator.artifacts.macos_firehose import F_PRIVATE, F_SUBSYSTEM, PRIVATE, parse_chunk
from analizator.artifacts.macos_tracev3 import iter_events

# Firehose chunk from mandiant/macos-UnifiedLogs (Apache-2.0) src/chunks/firehose/mod.rs tests.
MANDIANT_FIREHOSE = bytes([
    1, 96, 0, 0, 0, 0, 0, 0, 152, 0, 0, 0, 0, 0, 0, 0, 133, 16, 0, 0, 0, 0, 0, 0, 157, 38,
    0, 0, 0, 0, 0, 0, 136, 0, 0, 16, 0, 0, 0, 2, 42, 188, 25, 14, 104, 4, 0, 0, 2, 1, 4, 0,
    240, 243, 53, 0, 176, 232, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 16, 0, 12, 0, 176, 249, 0, 0,
    0, 0, 0, 128, 163, 133, 51, 0, 0, 0, 0, 0, 2, 1, 4, 0, 32, 250, 53, 0, 177, 232, 0, 0,
    0, 0, 0, 0, 209, 67, 85, 0, 16, 0, 12, 0, 177, 249, 0, 0, 0, 0, 0, 128, 237, 115, 51,
    0, 0, 0, 0, 0, 2, 1, 4, 0, 48, 57, 126, 0, 179, 232, 0, 0, 0, 0, 0, 0, 40, 101, 197, 1,
    16, 0, 12, 0, 178, 249, 0, 0, 0, 0, 0, 128, 105, 67, 61, 0, 0, 0, 0, 0])
# Non-activity body (flags 556) from the same project, src/chunks/firehose/nonactivity.rs tests.
MANDIANT_LOG_BODY = bytes([
    122, 179, 12, 13, 2, 0, 4, 0, 41, 0, 34, 9, 32, 4, 0, 0, 1, 0, 32, 4, 1, 0, 1, 0, 32,
    4, 2, 0, 14, 0, 0, 8, 2, 0, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 2, 0,
    0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 4, 1, 0, 0, 0, 0, 4, 1, 0, 0, 0, 0, 0, 100, 105,
    115, 112, 97, 116, 99, 104, 69, 118, 101, 110, 116, 0])


def test_lz4_overlapping_match_and_cross_block_history():
    blk1 = bytes([0x22]) + b"ab" + struct.pack("<H", 2)  # literals "ab", match off 2 len 6
    blk2 = bytes([0x00]) + struct.pack("<H", 8)  # no literals, match off 8 len 4 (from block 1)
    blk2 += bytes([0x10]) + b"!"  # trailing literal
    stream = (b"bv41" + struct.pack("<II", 8, len(blk1)) + blk1 + b"bv41" + struct.pack("<II", 5, len(blk2))
              + blk2 + b"bv4-" + struct.pack("<I", 2) + b"zz" + b"bv4$")
    assert lz4block.decompress_stream(stream) == b"abababab" + b"abab!" + b"zz"


@pytest.mark.parametrize("stream", [
    b"bv41" + struct.pack("<II", 4, 3) + bytes([0x00, 5, 0]) + b"bv4$",  # offset beyond output
    b"bv41" + struct.pack("<II", 9, 3) + bytes([0x20]) + b"ab" + b"bv4$",  # size mismatch
    b"bv4-" + struct.pack("<I", 2) + b"zz",  # no end marker
    b"xxxx",
    b"bv4-" + struct.pack("<I", 100) + b"z" * 100 + b"bv4$",  # over max_output below
])
def test_lz4_rejects_malformed(stream):
    with pytest.raises(lz4block.LZ4Error):
        lz4block.decompress_stream(stream, max_output=64)


def test_lz4_matches_reference_compressor():
    lz4 = pytest.importorskip("lz4.block")
    data = b"".join(b"line %d of the unified log\n" % (i % 37) for i in range(3000))
    comp = lz4.compress(data, store_size=False)
    stream = b"bv41" + struct.pack("<II", len(data), len(comp)) + comp + b"bv4$"
    assert lz4block.decompress_stream(stream) == data


def test_firehose_real_vector_from_mandiant():
    c = parse_chunk(MANDIANT_FIREHOSE[16:])
    assert c.proc_id == (4229, 9885) and c.base_ct == 4_844_959_677_482
    assert len(c.entries) == 3 and len({e.thread for e in c.entries}) == 3
    assert all(e.record == "activity" and e.level == "Info" and e.fmt.formatter == "shared_cache" for e in c.entries)


def test_log_body_real_vector_from_mandiant():
    entry = tb.log_entry(7, 5, MANDIANT_LOG_BODY, flags=556)
    c = parse_chunk(tb.firehose(1, 2, 100, entry)[16:])
    (e,) = c.entries
    assert (e.subsystem_id, e.fmt.formatter, e.fmt.pc_id) == (41, "large_shared_cache", 218936186)
    assert (e.fmt.large_offset, e.fmt.large_shared_cache, e.ct) == (2, 4, 105)
    assert e.args == ("", "", "dispatchEvent", 2, 0, 2, 0, 1, 1)


def _log_body() -> bytes:
    items = (bytes([0x22, 4]) + struct.pack("<HH", 0, 6) + bytes([0x00, 4]) + struct.pack("<i", -42)
             + bytes([0x21, 4]) + struct.pack("<HH", 0, 7) + bytes([0x01, 4]) + struct.pack("<HH", 0, 0x8000)
             + bytes([0x32, 4]) + struct.pack("<HH", 6, 3))
    return (struct.pack("<HHI", 0x0FF0, 7, 0xBEEF) + struct.pack("<H", 3) + bytes([0, 5]) + items
            + b"hello\x00" + b"\x01\x02\x03")


def _file(compress: bool = True) -> bytes:
    entry = tb.log_entry(77, 24, _log_body(), flags=F_PRIVATE | F_SUBSYSTEM | 0x2, level=0x10)
    fh = tb.firehose(9, 8, 1000, entry, private=b"secret\x00".ljust(16, b"\x00"), voff=0x0FF0)
    cat = tb.catalog(9, 8, pid=321, euid=501, subsystems={3: ("com.example.agent", "net")})
    return tb.header() + cat + tb.chunkset(fh + tb.firehose(5, 5, 0, b""), compress=compress)


@pytest.mark.parametrize("compress", [False, True])
def test_tracev3_end_to_end(compress):
    if compress:
        pytest.importorskip("lz4.block")
    stats: Counter[str] = Counter()
    (ev,) = list(iter_events(_file(compress), stats=stats))
    assert (ev.pid, ev.euid, ev.thread, ev.level, ev.record) == (321, 501, 77, "Error", "log")
    assert (ev.subsystem, ev.category) == ("com.example.agent", "net")
    assert ev.process_uuid == str(tb.MAIN).upper() and ev.dsc_uuid == str(tb.DSC).upper()
    assert ev.args == ("hello", -42, "secret", PRIVATE, b"\x01\x02\x03")
    assert (ev.fmt.formatter, ev.fmt.offset, ev.fmt.pc_id) == ("main_exe", 0x1234, 0xBEEF)
    assert ev.ct == 1024 and ev.time_ns == 1_700_000_000 * 10**9 + 1000  # 24 ticks * 125/3 ns
    assert stats["events"] == 1 and stats["inner_0x6001"] == 2


def test_tracev3_uses_timesync_for_wall_clock():
    ts = macos_timesync.parse(tb.timesync(125, 3, 5, [(0, 10**18), (900, 2 * 10**18)]))
    boot = ts[str(tb.BOOT).upper()]
    assert boot.to_unix_ns(30) == 10**18 + 1250 and boot.to_unix_ns(903) == 2 * 10**18 + 125
    (ev,) = list(iter_events(_file(False), boots=ts))
    assert ev.time_ns == 2 * 10**18 + 124 * 125 // 3


def test_tracev3_damage_is_counted_not_fatal():
    with pytest.raises(ValueError):
        list(iter_events(b"\x00" * 64))
    bad = tb.chunk(0x600D, b"bv41" + struct.pack("<II", 4, 3) + bytes([0x00, 5, 0]) + b"bv4$")
    stats: Counter[str] = Counter()
    events = list(iter_events(tb.header() + bad + tb.chunkset(tb.firehose(1, 1, 0, b""), compress=False), stats=stats))
    assert events == [] and stats["bad_chunkset"] == 1 and stats["inner_0x6001"] == 1


def test_timesync_stops_at_unknown_record():
    errors: list[str] = []
    boots = macos_timesync.parse(tb.timesync(1, 1, 0, [(5, 50)]) + b"XX\x10\x00", errors)
    assert list(boots.values())[0].syncs == [(5, 50)] and errors
