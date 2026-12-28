# FILE: tests/test_ntfs_artifacts.py
"""T-052: NTFS FILE records, $MFT detector, USN journal, $LogFile, $Boot/$AttrDef/$SDS/$UpCase:$Info, $I."""
import gzip
import struct
from pathlib import Path

import pytest

from analizator.artifacts import ntfs_meta, ntfs_secure
from analizator.artifacts.ntfs_record import NtfsError, apply_fixup, parse_record
from analizator.contracts.types import FileEntry
from analizator.plugins.standard import ntfs_logfile, ntfs_mft, ntfs_usn, windows_recyclebin
from tests import ntfs_build as nb

DATA = Path(__file__).parent / "data"
T0 = 1_700_000_000_123_456_700  # ns, 100 ns aligned
S = 1_000_000_000


class FakeFs:
    fs_type = "ntfs"

    def __init__(self, files: dict[str, bytes]) -> None:
        self.files = files

    def stat(self, path: str) -> FileEntry:
        if path not in self.files:
            raise LookupError(path)
        return FileEntry(path, 0, "file", len(self.files[path]))

    def read(self, path: str, offset: int, size: int) -> bytes:
        return self.files[path][offset:offset + size]

    def walk(self, path: str = "/"):
        return iter(self.stat(p) for p in self.files)


def system_records() -> list[bytes]:
    recs = [nb.file_record(i, f"$Meta{i}", 5, (T0,) * 4) for i in range(24)]
    recs[3] = nb.record(3, [nb.attr(0x10, nb.si((T0,) * 4)), nb.attr(0x30, nb.fn("$Volume", 5, (T0,) * 4)),
                            nb.attr(0x60, "DATA".encode("utf-16-le")), nb.attr(0x70, bytes(8) + b"\x03\x01\x01\x00")])
    recs[5] = nb.file_record(5, ".", 5, (T0,) * 4, data=None, is_dir=True)
    return recs


def mft_image() -> bytes:
    recs = system_records()
    recs.append(nb.file_record(24, "Users", 5, (T0,) * 4, data=None, is_dir=True))
    recs.append(nb.file_record(25, "secret.docx", 24, (T0 + 5 * S,) * 4, in_use=False, data=b"resident!"))
    whole = T0 - T0 % S - 86400 * 400 * S
    recs.append(nb.file_record(26, "evil.exe", 24, (whole,) * 4, fn_t=(T0 + 10 * S,) * 4))
    recs.append(nb.file_record(27, "ok.txt", 24, (T0 + 20 * S,) * 4))
    recs.append(bytes(1024))  # never used slot
    return b"".join(recs)


def test_fixup_and_record_fields():
    raw = nb.file_record(40, "a.txt", 5, (T0, T0 + S, T0 + 2 * S, T0 + 3 * S), data=b"hello")
    rec = parse_record(raw)
    assert rec.number == 40 and rec.in_use and not rec.is_dir
    assert rec.si == {"b": T0, "m": T0 + S, "c": T0 + 2 * S, "a": T0 + 3 * S}
    fn = rec.best_name()
    assert fn is not None and fn.name == "a.txt" and fn.parent & 0xFFFFFFFFFFFF == 5 and fn.namespace == "Win32&DOS"
    assert rec.streams[0].data == b"hello" and rec.streams[0].resident


def test_torn_record_and_overrun_rejected():
    raw = bytearray(nb.file_record(1, "x", 5, (T0,) * 4))
    raw[1022] ^= 0xFF  # sector tail no longer equals the update sequence number
    with pytest.raises(NtfsError, match="fixup"):
        parse_record(bytes(raw))
    bad = bytearray(nb.file_record(1, "x", 5, (T0,) * 4))
    struct.pack_into("<I", bad, 56 + 4, 5000)  # first attribute claims 5000 bytes
    with pytest.raises(NtfsError):
        parse_record(bytes(bad))
    with pytest.raises(NtfsError):
        apply_fixup(b"FILE" + b"\xff" * 4, b"FILE")


def test_nonresident_named_stream():
    raw = nb.record(50, [nb.attr(0x10, nb.si((T0,) * 4)), nb.attr(0x30, nb.fn("f", 5, (T0,) * 4)),
                         nb.nonresident(0x80, 123456), nb.nonresident(0x80, 26, "Zone.Identifier")])
    rec = parse_record(raw)
    assert [(s.name, s.size, s.resident) for s in rec.streams] == [("", 123456, False), ("Zone.Identifier", 26, False)]


def test_scan_mft_deleted_timestomp_volume():
    mft = mft_image()
    fs = FakeFs({"/$MFT": mft, "/$MFTMirr": mft[:4096], "/$Boot": nb.boot_sector(),
                 "/$Bitmap": b"\xff\x0f" + bytes(1022)})
    errors: list[str] = []
    arts = list(ntfs_mft.scan_mft(fs, [], errors))
    assert errors == []
    vol = next(a for a in arts if a.kind == "ntfs_volume")
    assert vol.data["volume_name"] == "DATA" and vol.data["ntfs_version"] == "3.1" and vol.data["dirty"]
    assert vol.data["mftmirr_matches"] and vol.data["serial"] == "66D6-7B00"
    assert vol.data["clusters"]["allocated"] == 12 and vol.data["clusters"]["clusters"] == 1023
    deleted = [a for a in arts if a.kind == "mft_deleted"]
    assert [a.source_path for a in deleted] == ["/Users/secret.docx"]
    assert deleted[0].data["resident_data"] and deleted[0].timestamp_ns == T0 + 5 * S
    stomp = [a for a in arts if a.kind == "mft_timestomp"]
    assert [a.source_path for a in stomp] == ["/Users/evil.exe"]
    assert set(stomp[0].data["reasons"]) == {"si_created_before_fn_created", "si_whole_seconds"}
    assert stomp[0].attack == ("T1070.006",) and stomp[0].data["severity"] == "medium"


def test_mftmirr_mismatch_is_reported():
    mft = mft_image()
    fs = FakeFs({"/$MFT": mft, "/$MFTMirr": bytes(4096)})
    vol = next(a for a in ntfs_mft.scan_mft(fs, [], []) if a.kind == "ntfs_volume")
    assert vol.data["mftmirr_matches"] is False and vol.data["severity"] == "low"


def test_no_mft_no_artifacts():
    assert list(ntfs_mft.scan_mft(FakeFs({}), [], [])) == []


def test_usn_records_paths_and_sparse_head():
    recs = nb.usn_v2(1000, T0, "evil.exe", 0x100, 26 | (1 << 48), 24 | (1 << 48))
    recs += nb.usn_v2(1072, T0 + S, "evil.exe", 0x200 | 0x80000000, 26 | (1 << 48), 24 | (1 << 48))
    j = bytes(3 * 64 * 1024) + recs + bytes(100)
    fs = FakeFs({"/$MFT": mft_image(), "/$Extend/$UsnJrnl:$J": j})
    read = lambda o, n: j[o:o + n]  # noqa: E731
    assert ntfs_usn.first_data(read, len(j)) == 3 * 64 * 1024
    errors: list[str] = []
    arts = list(ntfs_usn.scan_usnjrnl(fs, [], errors))
    assert errors == []
    assert [(a.source_path, a.data["reasons"], a.timestamp_ns) for a in arts] == [
        ("/Users/evil.exe", ["file_create"], T0), ("/Users/evil.exe", ["file_delete", "close"], T0 + S)]
    assert arts[0].data["file_record"] == 26 and arts[0].data["attributes"] == ["archive"]


def test_usn_record_cut_by_read_window(monkeypatch):
    monkeypatch.setattr(ntfs_usn, "CHUNK", 100)
    recs = b"".join(nb.usn_v2(i * 80, T0, f"f{i:02}", 0x100, 30, 5) for i in range(10))
    got = list(ntfs_usn.iter_usn(lambda o, n: recs[o:o + n], len(recs)))
    assert [r.name for r in got] == [f"f{i:02}" for i in range(10)]


def test_usn_garbage_is_skipped():
    junk = bytes(range(256)) * 64 + nb.usn_v2(5, T0, "ok", 0x2, 30, 5)
    assert [r.name for r in ntfs_usn.iter_usn(lambda o, n: junk[o:o + n], len(junk))] == ["ok"]


def test_logfile_names_and_restart():
    fnv = nb.fn("dropper.ps1", 24, (T0,) * 4, 77)
    data = nb.logfile([(500, 0x0E, 0x0F, nb.index_entry(28 | (1 << 48), fnv)),
                       (508, 0x02, 0x03, nb.file_record(28, "dropper.ps1", 24, (T0,) * 4)[:-512] + b"")])
    fs = FakeFs({"/$LogFile": data, "/$MFT": mft_image()})
    errors: list[str] = []
    arts = list(ntfs_logfile.scan_logfile(fs, [], errors))
    rst = arts[0]
    assert rst.kind == "logfile_restart" and rst.data["clean_dismount"] and rst.data["clients"] == ["NTFS"]
    names = [(a.source_path, a.data["action"], a.data["redo_op"]) for a in arts[1:]]
    assert ("/Users/dropper.ps1", "index_add", "AddIndexEntryAllocation") in names
    assert any(a.data["lsn"] == 508 and a.data["action"] == "record_init" for a in arts[1:])


def test_logfile_never_mounted_is_silent():
    errors: list[str] = []
    assert list(ntfs_logfile.scan_logfile(FakeFs({"/$LogFile": b"\xff" * 65536}), [], errors)) == []
    assert errors == []


def test_boot_attrdef_upcase_bitmap():
    b = ntfs_meta.parse_boot(nb.boot_sector())
    assert (b.cluster_size, b.record_size, b.serial_str(), b.signature_ok) == (4096, 1024, "66D6-7B00", True)
    with pytest.raises(NtfsError):
        ntfs_meta.parse_boot(bytes(512))
    entry = "$DATA".encode("utf-16-le").ljust(128, b"\0") + struct.pack("<IIIIqq", 0x80, 0, 0, 0, 0, -1)
    assert ntfs_meta.parse_attrdef(entry + bytes(160)) == [{
        "name": "$DATA", "type": "0x80", "known": True, "display_rule": 0, "collation": 0, "flags": "",
        "min_size": 0, "max_size": -1}]
    info = ntfs_meta.parse_upcase_info(struct.pack("<IIQIIIHH", 32, 0, 0xABC, 10, 0, 19041, 0, 0))
    assert info["windows_version"] == "10.0.19041" and info["crc64"] == "0000000000000ABC"
    stats = ntfs_meta.bitmap_stats(lambda o, n: b"\xff\x01\x00"[o:o + n], 3, 12)
    assert stats == {"clusters": 12, "allocated": 9, "free": 3, "allocated_pct": 75.0}


def test_sds_descriptors():
    sd = nb.security_descriptor("S-1-5-32-544", "S-1-5-18", [(0, 0x1F01FF, "S-1-5-18"), (1, 0x10000, "S-1-1-0")])
    block = nb.sds_entry(256, sd, 0) + nb.sds_entry(257, sd, 0x60)
    data = block.ljust(ntfs_secure.BLOCK, b"\0") + block.ljust(ntfs_secure.BLOCK, b"\0")  # primary + mirror
    errors: list[str] = []
    ds = list(ntfs_secure.iter_sds(lambda o, n: data[o:o + n], len(data), errors))
    assert errors == [] and [d.security_id for d in ds] == [256, 257]
    assert ds[0].owner == "S-1-5-32-544" and ntfs_secure.sid_name(ds[0].owner) == "Administrators"
    assert ds[0].dacl == [("allow", 0, "S-1-5-18", 0x1F01FF), ("deny", 0, "S-1-1-0", 0x10000)]


def test_recyclebin_v1_v2_and_r_presence():
    sid = "S-1-5-21-1-2-3-1001"
    files = {f"/$Recycle.Bin/{sid}/$IAB12CD.docx": nb.i_file("C:\\Users\\jan\\plan.docx", 1234, T0),
             f"/$Recycle.Bin/{sid}/$RAB12CD.docx": b"x" * 1234,
             f"/$Recycle.Bin/{sid}/$IZZ.txt": nb.i_file("D:\\a.txt", 5, T0 + S, version=1),
             f"/$Recycle.Bin/{sid}/$IBAD": b"\x07" + bytes(30)}
    fs = FakeFs(files)
    errors: list[str] = []
    arts = list(windows_recyclebin.scan_recyclebin(fs, fs.walk(), errors))
    assert len(errors) == 1 and "unknown $I version 7" in errors[0]
    got = {a.data["original_path"]: (a.data["r_present"], a.data["version"], a.timestamp_ns, a.data["sid"]) for a in arts}
    assert got == {"C:\\Users\\jan\\plan.docx": (True, 2, T0, sid), "D:\\a.txt": (False, 1, T0 + S, sid)}


def test_real_ntfs_image_volume_summary(tmp_path):
    pytsk3 = pytest.importorskip("pytsk3")  # noqa: F841
    from analizator.contracts.types import Partition
    from analizator.fs.tsk import TskFileSystem
    from analizator.imageio.raw import RawImage

    raw = tmp_path / "ntfs.raw"
    raw.write_bytes(gzip.decompress((DATA / "ntfs.raw.gz").read_bytes()))
    img = RawImage(str(raw))
    fs = TskFileSystem(img, Partition(0, 0, img.info().size, "none", ""))
    errors: list[str] = []
    arts = list(ntfs_mft.scan_mft(fs, [], errors)) + list(ntfs_logfile.scan_logfile(fs, [], errors))
    assert errors == []
    vol = arts[0].data
    assert (vol["volume_name"], vol["ntfs_version"], vol["mftmirr_matches"], vol["serial"]) == (
        "ntfs_test", "3.1", True, "66D6-7B00")
    assert [a.kind for a in arts] == ["ntfs_volume"]  # no deleted files; mkntfs leaves $LogFile all 0xFF
    sds = fs.read("/$Secure:$SDS", 0, 1 << 20)
    ds = list(ntfs_secure.iter_sds(lambda o, n: sds[o:o + n], len(sds), errors))
    assert ds and errors == [] and ds[0].owner == "S-1-5-32-544" and ds[0].dacl[0][2] == "S-1-5-18"


def test_usn_max_journal_created():
    mx = struct.pack("<QQQq", 32 << 20, 8 << 20, nb.filetime(T0), 4096)
    j = nb.usn_v2(4096, T0, "a", 0x100, 30, 5)
    fs = FakeFs({"/$Extend/$UsnJrnl:$J": j, "/$Extend/$UsnJrnl:$Max": mx})
    arts = list(ntfs_usn.scan_usnjrnl(fs, [], []))
    assert arts[0].kind == "usn_journal" and arts[0].timestamp_ns == T0 and arts[0].data["lowest_valid_usn"] == 4096
    assert [a.kind for a in arts[1:]] == ["usn_record"]


def test_reused_parent_not_attributed_to_new_directory():
    recs = system_records()
    recs.append(nb.file_record(24, "replacement", 5, (T0,) * 4, seq=2, is_dir=True))
    recs.append(nb.file_record(25, "lost.txt", 24, (T0,) * 4, in_use=False))
    recs.append(nb.file_record(26, "nested", 24, (T0,) * 4, is_dir=True))
    recs.append(nb.file_record(27, "child.txt", 26, (T0,) * 4, in_use=False))
    usn = nb.usn_v2(100, T0, "lost.txt", 0x200, 25, 24 | (1 << 48))
    usn += nb.usn_v2(200, T0, "new.txt", 0x100, 28, 24 | (2 << 48))
    entry = nb.index_entry(25 | (1 << 48), nb.fn("lost.txt", 24, (T0,) * 4))
    fs = FakeFs({"/$MFT": b"".join(recs), ntfs_usn.PATH: usn,
                 "/$LogFile": nb.logfile([(500, 0x0E, 0x0F, entry)])})
    deleted = [a.source_path for a in ntfs_mft.scan_mft(fs, [], []) if a.kind == "mft_deleted"]
    assert deleted == ["/$OrphanFiles/lost.txt", "/$OrphanFiles/nested/child.txt"]
    assert [a.source_path for a in ntfs_usn.scan_usnjrnl(fs, [], [])] == [
        "/$OrphanFiles/lost.txt", "/replacement/new.txt"]
    names = [a.source_path for a in ntfs_logfile.scan_logfile(fs, [], []) if a.kind == "logfile_name"]
    assert names == ["/$OrphanFiles/lost.txt"]


def test_cycle_and_non_directory_are_not_absolute_paths():
    paths = ntfs_mft.Paths.sized(28)
    for n, parent, directory in [(24, 25, True), (25, 24, True), (26, 5, False), (27, 26, False)]:
        paths.add(parse_record(nb.file_record(n, str(n), parent, (T0,) * 4, is_dir=directory), n))
    assert paths.path(24) == "/$OrphanFiles/25/24"
    assert paths.path(27) == "/$OrphanFiles/27"
    assert paths.path(24, depth=1) == "/$OrphanFiles/24"


def test_full_reference_and_reused_index_entry():
    from analizator.plugins.standard import ntfs_indexes

    paths = ntfs_mft.Paths.sized(27)
    paths.add(parse_record(nb.file_record(5, ".", 5, (T0,) * 4, is_dir=True), 5))
    paths.add(parse_record(nb.file_record(24, "folder", 5, (T0,) * 4, is_dir=True, seq=65535), 24))
    raw = nb.fn("leaf", 24, (T0,) * 4, parent_seq=65535)
    paths.add(parse_record(nb.record(25, [nb.attr(0x30, raw)]), 25))
    assert paths.path(25) == "/folder/leaf"
    assert paths.parent_path(24) == "/folder"
    assert paths.parent_path(5 | (2 << 48)).startswith("/$OrphanFiles")
    assert paths.parent_path(24 | (1 << 64)).startswith("/$OrphanFiles")
    entry = {"mft_record": 24, "mft_sequence": 1}
    assert ntfs_indexes._locate(paths, entry) == "/$OrphanFiles/record-24"
    assert entry["record_reused"] is True


def test_scheduled_ntfs_stages_reuse_mft_records_without_changing_results():
    from analizator.parallel_scan_groups import detector_units
    from analizator.worker.tasks.fs_scan import scan_artifacts

    filename = nb.fn("note.txt", 24, (T0,) * 4)
    mft = mft_image()
    files = {"/$MFT": mft, "/$MFTMirr": mft[:4096],
             ntfs_usn.PATH: nb.usn_v2(100, T0, "note.txt", 0x100, 25, 24 | (1 << 48)),
             "/$LogFile": nb.logfile([(500, 0x0E, 0x0F, nb.index_entry(25 | (1 << 48), filename))])}

    class MeasuredFs(FakeFs):
        mft_bytes = 0

        def read(self, path, offset, size):
            data = super().read(path, offset, size)
            if path == "/$MFT":
                self.mft_bytes += len(data)
            return data

    dets = ["mft", "usnjrnl", "logfile"]
    errors, separate = [], []
    reads = []
    for name in dets:
        fs = MeasuredFs(files)
        separate.extend(scan_artifacts(fs, {"detectors": [name]}, errors))
        reads.append(fs.mft_bytes)
    assert errors == []
    shared = MeasuredFs(files)
    [unit] = detector_units(dets)
    assert list(scan_artifacts(shared, {"detectors": unit}, errors)) == separate
    assert errors == []
    assert all(n >= len(mft) for n in reads)
    assert shared.mft_bytes == reads[0]
