"""Parity checks for the optional 0.11 kernels. No case image is required."""
import random
import struct
from unittest.mock import patch

import pytest

from analizator.artifacts import evtx_binxml as xml
from analizator.artifacts import ntfs_badclus, ntfs_record
from analizator.detect import windows_correlation as wc
from analizator.gui import process_tree
from analizator.native_core import kernel
from tests import ntfs_build
from tests.test_process_tree import SOURCE, event

pytestmark = pytest.mark.skipif(kernel("template_ops") is None, reason="requires native core 0.11")


def test_template_definition_and_cache():
    # Fragment header, open element, external name, optional attribute,
    # close start tag, required substitution, end element and EOF.
    body = (b"\x0f\x01\x01\x00" + struct.pack("<BHII", 0x41, 0, 0, 128)
            + bytes(4) + struct.pack("<BIBHB", 6, 148, 14, 1, 1)
            + struct.pack("<BBHB", 2, 13, 0, 1) + bytes([4, 0]))
    chunk = bytearray(256)
    struct.pack_into("<I", chunk, 20, len(body))
    chunk[24:24 + len(body)] = body
    for pos, name in [(128, "Event"), (148, "Name")]:
        struct.pack_into("<H", chunk, pos + 6, len(name))
        chunk[pos + 8:pos + 8 + len(name) * 2] = name.encode("utf-16-le")
    data = bytes(chunk)
    decode = kernel("template_ops")
    assert decode(data, 24, 24 + len(body), 6, 64) is not None
    assert decode(data, 24, 24 + len(body), 5, 64) is None
    assert decode(data[:100], 24, 24 + len(body), 20, 64) is None
    assert decode(b"\x0c", 0, 1, 20, 64) is None
    native = xml.Parser(data)
    ref = xml.Parser(data)
    with patch.object(xml, "_NATIVE", None):
        expected = ref._definition(0, 0)
    actual = native._definition(0, 0)
    assert actual == expected
    assert native._definition(0, 0) is actual
    assert native.nodes == ref.nodes == 6
    assert xml.instantiate(actual, ["x"]) == [xml.Node("Event", {}, ["x"])]


def test_named_attributes_and_runs():
    data = ntfs_build.record(9, [ntfs_build.attr(128, b"resident", "ads"),
                                 ntfs_build.nonresident(128, 4096, "$Bad")])
    for name in (None, "ads", "$Bad"):
        with patch.multiple(ntfs_record, _stream_attributes=None, _file_attributes=None):
            expected = ntfs_record.parse_record(data, mapping_for=name)
        assert ntfs_record.parse_record(data, mapping_for=name) == expected
    raw = ntfs_record.apply_fixup(data, b"FILE")
    end, = struct.unpack_from("<I", raw, 24)
    assert kernel("stream_attributes")(bytes(raw[56:end]), "$Bad")[-1][3] is not None
    count = kernel("bad_clusters")
    valid = bytes([1, 3, 17, 2, 3, 1, 5, 0])
    assert count(valid, 10, 10) == 2
    for data in (valid, valid[:-1], b"\x01", b"\x11\x01\xff\0", b"\x09", b"\x01\xff\0"):
        mapping = ntfs_record.StreamMapping(0, 9, 0, data)
        def outcome(run=mapping):
            try:
                return ntfs_badclus._count(run, 10, 10)
            except ntfs_record.NtfsError as exc:
                return str(exc)
        with patch.object(ntfs_badclus, "_native_count", None):
            expected_count = outcome()
        assert outcome() == expected_count


def test_vhdx_bitmap_and_short_table():
    block = 1 << 20
    # Ratio 2, so the third BAT entry is a bitmap, never a payload.
    bat = struct.pack("<4Q", 5 * block + 6, 0, 99 * block + 6, 8 * block + 6)
    ranges = kernel("vhdx_ranges")
    assert ranges(bat, block, 2, block - 8, 2 * block + 7) == [
        (6 * block - 8, 8), (None, block), (8 * block, 7)]
    assert ranges(bat[:-1], block, 2, block - 8, 2 * block + 7) is None
    assert ranges(bat, block, 0, 0, 1) is None


def test_pid_reuse_host_exit_and_cycles():
    child = dict(ProcessId=45, ParentProcessName="x.exe", NewProcessId=91)
    rows = [event(1, 4688, NewProcessId=45, NewProcessName="X.EXE"),
            event(2, 4688, **child), event(3, 4688, host="other", **child),
            event(4, 4689, ProcessId=45), event(5, 4688, **child),
            event(6, 4688, NewProcessId=45, NewProcessName="z.exe"), event(7, 4688, **child)]
    with patch.multiple(process_tree, _parents=None, _cycles=None):
        expected = process_tree.build(rows[::-1], SOURCE)
    assert process_tree.build(rows[::-1], SOURCE) == expected
    assert kernel("process_cycles")([1, 2, 1, None, 3]) == [0, 1, 2]


@pytest.mark.parametrize("kind", ["temporal", "temporal_ordered", "event_count", "value_count"])
def test_correlation_windows(kind):
    plan = wc.Plan(kind, ("host",), 5, distinct="user" if kind == "value_count" else "", refs=("a", "b", "c"))

    def run():
        scan = wc.Scan(plan, nested=True)
        rng = random.Random(123)
        results = []
        for i in range(500):
            time = i // 3
            hits = {i % 3: wc.Evidence((i,)), rng.randrange(3): wc.Evidence((i, i + 1))}
            results.append(scan.add({"timestamp_ns": time}, {"host": str(i % 2), "user": str(i % 9)}, hits))
        return results

    with patch.object(wc, "_native", None):
        expected = run()
    assert run() == expected
