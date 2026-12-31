"""Compare the release extension against the Python reference on identical bytes."""
import mmap
import random
import struct
from tempfile import TemporaryFile
from unittest.mock import patch

import pytest

from analizator import scan_priority, scan_ram
from analizator.artifacts import evtx_binxml, ntfs_record
from analizator.gui import incident_links
from analizator.native_core import kernel
from analizator.plugins.standard import ntfs_usn, signatures
from tests import ntfs_build

pytestmark = pytest.mark.skipif(kernel("substitutions") is None, reason="requires native core 0.3")


def test_substitutions():
    rng = random.Random(512)
    data = [(t, rng.randbytes(13)) for t in range(22)]
    desc = b"".join(struct.pack("<HBx", len(b), t) for t, b in data)
    chunk = desc + b"".join(b for t, b in data)
    parse = kernel("substitutions")
    values, pending, stop = parse(chunk, 0, len(data))
    assert stop == len(chunk)
    for i, pos, size, kind in pending:
        values[i] = evtx_binxml.value(kind, chunk[pos:pos+size])
    with patch.object(evtx_binxml, "_NATIVE", None):
        expected = [evtx_binxml.value(t, b) for t, b in data]
    assert values == expected
    assert list(map(type, values)) == list(map(type, expected))
    assert parse(chunk[:-1], 0, len(data)) is None
    assert parse(chunk, len(chunk)+1, 0) is None
    assert parse(chunk, 0, 2**31) is None


def test_headers():
    rng = random.Random(511)
    headers = [rng.randbytes(i) for i in range(513)]
    for rule in signatures.SIGNATURES:
        header = bytearray(512)
        for offset, prefix in rule.magics:
            header[offset:offset+len(prefix)] = prefix
        headers.append(bytes(header))
    assert signatures._native_rules
    with patch.object(signatures, "_native_rules", None):
        reference = [signatures.identify(h) for h in headers]
    assert [signatures.identify(h) for h in headers] == reference


def test_fixup_and_usn():
    assert ntfs_record._fixup and ntfs_usn._usn
    for magic in (b"FILE", b"RCRD", b"INDX", b"RSTR"):
        page = ntfs_build.with_fixup(bytearray(magic + bytes(4092)), 48, 8)
        with patch.object(ntfs_record, "_fixup", None):
            expected = ntfs_record.apply_fixup(page, magic)
        assert ntfs_record.apply_fixup(page, magic) == expected
        with pytest.raises(ntfs_record.NtfsError, match="sector 7"):
            ntfs_record.apply_fixup(page[:-2]+b"xx", magic)
        with pytest.raises(ntfs_record.NtfsError, match="bad update"):
            ntfs_record.apply_fixup(page[:100], magic)
    v3 = struct.pack("<IHHQQQQqqIIIIHH", 80, 3, 0, 3, 4, 5, 6, -7, 0, 9, 10, 0, 12, 4, 76)
    for raw in (ntfs_build.usn_v2(2, 1700000000000000000, "A😀", 256, 1, 2),
                v3 + b"A\x00B\x00", v3 + bytes(4), v3 + b"x"):
        for n in range(len(raw)+1):
            sample = b"prefix" + raw[:n]
            with patch.object(ntfs_usn, "_usn", None):
                expected = ntfs_usn.parse_usn(sample, 6, 100)
            assert ntfs_usn.parse_usn(sample, 6, 100) == expected


def test_index_and_cache():
    assert scan_priority._contains_key and scan_ram._join_blocks
    with TemporaryFile() as f:
        keys = [bytes([i])*32 for i in range(0, 256, 2)]
        packed = b"".join(keys)
        f.write(packed)
        f.flush()
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            for data in (packed, mm):
                index = scan_priority._SortedKeys(data)
                for i in range(256):
                    key = bytes([i])*32
                    assert (key in index) == (key in keys)
    assert scan_ram._join_blocks([(b"abc", 1, 3), (b"def", 0, 2)]) == b"bcde"
    with pytest.raises(ValueError):
        scan_ram._join_blocks([(b"abc", 2, 4)])


def test_large_mapped_priority_snapshot():
    count = scan_priority.MEMORY_KEYS + 3
    keys = [(2 * i + 2).to_bytes(32, "big") for i in range(count)]
    with TemporaryFile() as f:
        f.write(b"".join(keys))
        f.flush()
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            index = scan_priority.unpack(mm)
            assert isinstance(index, scan_priority._SortedKeys)
            assert not index._starts
            for _ in range(32):
                assert b"short" not in index
            assert keys[-1] in index and not index._starts
            probes = [*keys[::128], *keys[127::128], keys[-1], bytes(32), b"", b"x" * 33,
                      *((int.from_bytes(k, "big") - 1).to_bytes(32, "big") for k in keys[::128])]
            with patch.object(scan_priority, "_contains_key", None):
                reference = scan_priority.unpack(mm)
                expected = [k in reference for k in probes]
            assert [k in index for k in probes] == expected
            assert index._starts == keys[::128]
            assert [k in index for k in probes] == expected
        with pytest.raises(ValueError):
            _ = keys[0] in index
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_COPY) as writable:
            index = scan_priority.unpack(writable)
            for key in keys[:32]:
                assert key in index
            replacement = (int.from_bytes(keys[128], "big") - 1).to_bytes(32, "big")
            writable[4096:4128] = replacement
            assert replacement in index and keys[128] not in index
        with mmap.mmap(f.fileno(), count * 32 - 1, access=mmap.ACCESS_READ) as short:
            with pytest.raises(ValueError, match="invalid scan priority"):
                scan_priority.unpack(short)


def test_mapped_lookup_tail_and_crc():
    from analizator.imageio import vhdx

    crc = kernel("crc32c")
    if crc is None:
        pytest.skip("requires native core 0.7")
    rng = random.Random(519)
    with patch.object(vhdx, "_crc32c", None):
        for size in (*range(33), 4096, 65536, 65537):
            data = rng.randbytes(size)
            assert crc(data) == vhdx.crc32c(data)
    for count in (1, 63, 64, 65, 127, 129, 4097):
        keys = sorted(rng.randbytes(32) for _ in range(count))
        expected = set(keys)
        with TemporaryFile() as f:
            f.write(b"".join(keys))
            f.flush()
            with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                index = scan_priority._SortedKeys(mm)
                for key in [*keys, bytes(32), bytes([255]) * 32, b"", *(rng.randbytes(32) for _ in range(100))]:
                    assert (key in index) == (key in expected)


def test_sigma_rule_index_filters_only_logsource():
    index = kernel("RuleIndex")
    if index is None:
        pytest.skip("requires native rule index")
    rules = index([(None, None, None), ("windows", "process_creation", None),
                   ("linux", None, "auth"), ("windows", None, "security")])
    assert rules.candidates("windows", ("process_creation",), ("security",)) == [0, 1, 3]
    assert rules.candidates("linux", ("file_event",), ("auth",)) == [0, 2]
    assert rules.candidates("macos", ("process_creation",), ("auth",)) == [0]


def test_link_order_and_wide_timestamps():
    assert incident_links._file_links
    rng = random.Random(42)
    rows = [(rng.randrange(500), i, rng.randrange(100), rng.choice([1, 11, 23, 26])) for i in range(5000)]
    for batch in (rows, [*rows, (2**70, len(rows), 1, 1)]):
        with patch.object(incident_links, "_file_links", None):
            expected = incident_links._pairs(batch)
        assert incident_links._pairs(batch) == expected


@pytest.mark.skipif(scan_ram._queue is None, reason="requires native core 0.4")
@pytest.mark.parametrize("ahead", [0, 1, 4, 17])
def test_native_read_queue(ahead):
    ref = scan_ram._ReadQueue(17, ahead, 13)
    native = scan_ram._queue(17, ahead, 13)
    for index in (16, 3, 0, 6, 8, 15, 2):
        assert ref.follow(index) == native.follow(index)
        for urgent in (index, index, 9):
            ref.push(urgent)
            native.push(urgent)
        for _ in range(5):
            assert ref.take() == native.take()
    ref.push(7)
    native.push(7)
    assert ref.drain() == native.drain() == [7]
    assert ref.take() == native.take() == (None, False)


@pytest.mark.skipif(scan_ram._read_raw is None, reason="requires native Unix reader")
def test_native_raw_identity(tmp_path):
    path = tmp_path / "image.001"
    path.write_bytes(bytes(range(256)))
    expected = scan_ram.identity(path.stat())
    read = scan_ram._read_raw
    assert read(str(path), expected, 7, 249) == scan_ram._raw(str(path), expected, 7, 249)
    with pytest.raises(ValueError):
        read(str(path), expected, 255, 2)
    path.rename(tmp_path / "original")
    path.write_bytes(bytes(256))
    with pytest.raises(OSError):
        read(str(path), expected, 0, 1)


def test_native_scan_keys_and_streams():
    import hashlib

    from analizator.hashing import hash_chunks

    native = kernel("file_hashes")
    if native is None:
        pytest.skip("requires native core 0.5")
    keys = kernel("reference_keys")
    for size in (0, 1, 55, 56, 64, 512, 1024, 4097, 65536):
        body = random.Random(size).randbytes(size)
        ref = hash_chunks([body])
        assert native(iter([body[:2], b"", body[2:]])) == (size, ref.md5, ref.sha1, ref.sha256)
        values = (ref.sha256.upper(), ref.sha1, ref.md5)
        assert keys(*values) == tuple(bytes.fromhex(s) for s in values)
        assert keys("z"*64, ref.sha1, ref.md5) is None
    path = "/żółć/\ud800"
    assert scan_priority.key(path) == hashlib.sha256(path.encode("utf8", "surrogatepass")).digest()

    def broken():
        yield b"header"
        raise OSError("test read error")

    with pytest.raises(OSError, match="test read error"):
        native(broken())


def test_native_numeric_arrays_and_systemtime():
    if not kernel("file_attributes"):
        pytest.skip("requires native core 0.6")
    parse = kernel("substitutions")
    for kind in (11, 12, 18, *range(0x83, 0x8D)):
        for size in (0, 1, 3, 4, 7, 8, 15, 16, 33, 255):
            raw = bytes(i % 123 for i in range(size))
            chunk = struct.pack("<HBx", size, kind) + raw
            result = parse(chunk, 0, 1)
            if kind in (11, 12) and size < (4 if kind == 11 else 8):
                assert result is None
                continue
            if kind == 18 and size < 16:
                assert result[1] == [(0, 4, size, kind)]
                continue
            assert result == ([evtx_binxml.value(kind, raw)], [], len(chunk))
            assert parse(chunk[:-1], 0, 1) is None


def test_native_resident_boundaries():
    probe = kernel("file_attributes")
    if probe is None:
        pytest.skip("requires native core 0.6")
    raw = ntfs_build.file_record(42, "żółć.txt", 5, (0, 1, 2, 3), data=b"a" * 512)
    buf = ntfs_record.apply_fixup(raw, b"FILE")
    end, = struct.unpack_from("<I", buf, 24)
    assert [k for k, _ in probe(buf, 56, end)] == [16, 48, 128]
    assert probe(buf, 56, end - 5) is None
    assert probe(buf, end, 56) is None
    assert probe(buf, 56, end + len(buf)) is None

    def outcome(data, mapping):
        try:
            return ntfs_record.parse_record(data, mapping_for=mapping)
        except ntfs_record.NtfsError as exc:
            return str(exc)

    cases = [raw, ntfs_build.record(2, [ntfs_build.attr(128, b"x", "ads")]),
             ntfs_build.record(3, [ntfs_build.nonresident(128, 4096)])]
    for pos in range(56, 80):
        cases.append(raw[:pos] + b"\xff" + raw[pos + 1:])
    for data in cases:
        for mapping in (None, ""):
            with patch.object(ntfs_record, "_file_attributes", None):
                expected = outcome(data, mapping)
            assert outcome(data, mapping) == expected


@pytest.mark.skipif(kernel("ntfs_filename") is None, reason="requires native core 0.9")
def test_ntfs_clocks_and_names():
    clocks = struct.pack("<4Q", 0, 1, 116444736000000000, 2**64 - 1)
    rng = random.Random(901)
    assert ntfs_record._native_times(clocks[:-1]) is None
    for raw in (clocks, *(rng.randbytes(32) for _ in range(100))):
        with patch.object(ntfs_record, "_native_times", None):
            expected = ntfs_record._times(raw, 0)
        assert ntfs_record._times(raw, 0) == expected
    for name in (b"", "żółć🚀".encode("utf-16-le"), b"\x00\xd8", b"\x00\xdc", rng.randbytes(510)):
        value = rng.randbytes(8) + clocks + rng.randbytes(24) + bytes([len(name) // 2, 255]) + name
        for end in (0, 64, 65, len(value) - 1):
            assert ntfs_record._native_filename(value[:end]) is None
            with pytest.raises(ntfs_record.NtfsError):
                ntfs_record._filename(value[:end])
        with patch.object(ntfs_record, "_native_filename", None):
            expected_name = ntfs_record._filename(value)
        assert ntfs_record._filename(value) == expected_name
        assert ntfs_record._filename(value + b"padding") == expected_name


def test_native_evidence_merge_order_and_truncation():
    from analizator.detect import windows_correlation as wc

    native = kernel("merge_evidence_v2")
    if native is None:
        pytest.skip("requires native core 0.12.1")
    assert wc._merge_evidence is native
    cases = [(), ((1, 2), (2, 3)), (tuple(range(200)),),
             ((-1, 0, 1), tuple(range(120, 260))),
             (tuple(range(128)), (127, 128, 0, 127))]
    rng = random.Random(523)
    for _ in range(100):
        cases.append(tuple(tuple(rng.randrange(-50, 250) for _ in range(rng.randrange(80)))
                           for _ in range(rng.randrange(5))))
    for parts in cases:
        evidence = [wc.Evidence(ids) for ids in parts]
        with patch.object(wc, "_merge_evidence", None):
            expected = wc.Evidence.merge(iter(evidence))
        assert native(parts) == (list(expected.ids), expected.truncated)
        assert wc.Evidence.merge(iter(evidence)) == expected
        inherited = [wc.Evidence((), True), *evidence]
        assert wc.Evidence.merge(iter(inherited)) == wc.Evidence(expected.ids, True)
    wide = wc.Evidence((2**64, -1), True)
    assert wc.Evidence.merge(iter([wide, wide])) == wide


def test_nested_evidence_collisions_and_invalid_ids():
    from analizator.detect.windows_correlation import Evidence

    merge = kernel("merge_evidence_v2")
    if merge is None:
        pytest.skip("requires native core 0.12.1")

    # Force all entries to start in slot zero, including the replaceable tail.
    collisions = [i for i in range(65536) if (i * 0x9E3779B97F4A7C15) >> 56 & 255 == 0]
    prefix = tuple(collisions[:127])
    a, b = collisions[127:129]
    assert merge((prefix, (a, a), prefix)) == ([*prefix, a], False)
    assert merge((prefix, (a, b, a), prefix)) == ([*prefix, a], True)
    assert merge((prefix, [a, b, *prefix])) == ([*prefix, b], True)
    assert merge([[a, a, b], [a]]) == ([a, b], False)
    assert merge(((-(2**63), 2**63 - 1),)) == ([-(2**63), 2**63 - 1], False)

    with pytest.raises(TypeError):
        merge((prefix, (a, b, None)))
    with pytest.raises(OverflowError):
        merge((prefix, (a, b, 2**80)))
    assert Evidence.merge([Evidence(prefix), Evidence((a, b, 2**80))]) == Evidence((*prefix, 2**80), True)
