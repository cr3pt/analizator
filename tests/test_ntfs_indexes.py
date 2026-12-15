# FILE: tests/test_ntfs_indexes.py
"""T-052g: NTFS view indexes ($ObjId, $Reparse, $Quota, $Secure:$SII/$SDH) and INDX slack.

tests/data/ntfs_idx.raw.gz: 8 MiB volume from mkntfs, filled through ntfs-3g (scripts/ntfs_index_fixture.sh):
40 files with own owners (44 descriptors), 30 v1 object IDs (MAC 00:11:22:33:44:55, files f29/f30 deleted),
junction j1, symlink s1, AppExecLink a1.
"""
import gzip
import json
import random
import struct
import uuid
from pathlib import Path

import pytest

from analizator.artifacts import ntfs_index, ntfs_indexes, ntfs_views
from analizator.artifacts.ntfs_record import NtfsError
from analizator.cli import main
from tests import ntfs_build as nb

DATA = Path(__file__).parent / "data"
T0 = 1767323045  # time of object ID i = T0 + i (2026-01-02T03:04:05Z)


def v1(i: int) -> bytes:
    t = (T0 + i) * 10_000_000 + ntfs_views.UUID_EPOCH
    return uuid.UUID(fields=(t & 0xFFFFFFFF, t >> 32 & 0xFFFF, t >> 48 & 0x0FFF | 0x1000, 0x80, i, 0x001122334455)).bytes_le


def objid_data(rec: int, seq: int = 1) -> bytes:
    return struct.pack("<Q", seq << 48 | rec) + bytes(16) + v1(99) + bytes(16)


def test_uuid_v1_time_and_mac():
    d = ntfs_views.uuid_v1(v1(1))
    assert d == {"time_ns": (T0 + 1) * 10**9, "mac": "00:11:22:33:44:55", "multicast": False}
    assert ntfs_views.uuid_v1(uuid.uuid4().bytes_le) is None and ntfs_views.uuid_v1(bytes(16)) is None


def test_root_and_blocks_with_slack_dedup():
    live = [nb.view_entry(v1(i), objid_data(30 + i)) for i in range(3)]
    gone = nb.view_entry(v1(7), objid_data(77))
    block = nb.indx_block(live[1:], slack=[live[1], gone, b"\xff" * 24])  # stale copy of a live key + removed one
    root = nb.index_root(live[:1], large=True)
    errors: list[str] = []
    ents = ntfs_index.entries(root, block + bytes(4096), b"\x01", errors)
    assert errors == []
    assert [(e.key, e.slack, e.block) for e in ents] == [
        (v1(0), False, None), (v1(1), False, 0), (v1(2), False, 0), (v1(7), True, 0)]
    d = ntfs_views.objid(ents[-1].key, ents[-1].data)
    assert d["mft_record"] == 77 and d["object_id_v1"]["time_ns"] == (T0 + 7) * 10**9
    assert d["birth_object_id_v1"]["time_ns"] == (T0 + 99) * 10**9 and "birth_volume_id" not in d


def test_unused_block_is_carved_only_and_torn_block_reported():
    b0 = nb.indx_block([nb.view_entry(b"K" * 4, b"d" * 20)])
    torn = bytearray(nb.indx_block([nb.view_entry(b"T" * 4, b"d" * 20)]))
    torn[1022:1024] = b"\0\0"
    errors: list[str] = []
    ents = list(ntfs_index.iter_alloc(b0 + bytes(torn), 4096, b"\x00", errors, what="$X"))
    assert [(e.key, e.slack) for e in ents] == [(b"KKKK", True)]  # bitmap says free: whole block is slack
    assert errors and "torn write" in errors[0]
    with pytest.raises(NtfsError):
        list(ntfs_index.iter_alloc(b0, 1000, None, errors))


def test_reparse_target_decoding():
    sub, prn = r"\??\C:\Data".encode("utf-16-le"), r"C:\Data".encode("utf-16-le")
    body = struct.pack("<HHHH", 0, len(sub), len(sub), len(prn)) + sub + prn
    raw = struct.pack("<IHH", 0xA0000003, len(body), 0) + body
    assert ntfs_views.reparse_target(raw) == {"substitute": r"\??\C:\Data", "print_name": r"C:\Data"}
    bad = struct.pack("<IHH", 0xA0000003, 8, 0) + struct.pack("<HHHH", 0, 400, 0, 2)
    with pytest.raises(NtfsError):
        ntfs_views.reparse_target(bad)
    assert ntfs_views.tag_name(0x9000301A) == "cloud" and ntfs_views.tag_name(0x12345678) == "0x12345678"


def test_garbage_never_raises_unexpected():
    rnd = random.Random(7)
    for _ in range(300):
        blob = bytearray(nb.indx_block([nb.view_entry(v1(1), objid_data(40))], [nb.view_entry(v1(2), b"x" * 8)]))
        for _ in range(rnd.randint(1, 40)):
            blob[rnd.randrange(24, 4096)] = rnd.randrange(256)
        errors: list[str] = []
        try:
            for e in ntfs_index.iter_alloc(bytes(blob), 4096, None, errors):
                for fn in (ntfs_views.objid, ntfs_views.sii, ntfs_views.quota):
                    try:
                        fn(e.key, e.data)
                    except NtfsError:
                        pass
        except NtfsError:
            pass


def _fs(tmp_path):
    pytest.importorskip("pytsk3")
    from analizator.contracts.types import Partition
    from analizator.fs.tsk import TskFileSystem
    from analizator.imageio.raw import RawImage

    raw = tmp_path / "idx.raw"
    raw.write_bytes(gzip.decompress((DATA / "ntfs_idx.raw.gz").read_bytes()))
    img = RawImage(str(raw))
    return TskFileSystem(img, Partition(0, 0, img.info().size, "none", "")), raw


def test_real_volume_indexes(tmp_path):
    fs, _ = _fs(tmp_path)
    errors: list[str] = []
    arts = list(ntfs_indexes.scan_ntfsindex(fs, [], errors))
    assert errors == []
    sec = next(a.data for a in arts if a.kind == "ntfs_secure_index")
    assert (sec["sii_entries"], sec["sdh_entries"], sec["sds_descriptors"], sec["severity"]) == (44, 44, 44, "info")
    objs = {a.source_path: a for a in arts if a.kind == "ntfs_objid"}
    assert len(objs) == 28 and "/d/f29" not in objs
    f3 = objs["/d/f3"]
    assert f3.timestamp_ns == (T0 + 3) * 10**9 and f3.data["object_id_v1"]["mac"] == "00:11:22:33:44:55"
    rep = {a.source_path: a.data for a in arts if a.kind == "ntfs_reparse"}
    assert rep["/j1"]["tag_name"] == "mount_point" and rep["/j1"]["print_name"] == r"C:\Users\Public"
    assert rep["/s1"]["tag_name"] == "symlink" and rep["/s1"]["substitute"].endswith(r"System32\cmd.exe")
    assert rep["/a1"]["target"] == r"C:\Program Files\WindowsApps\winget.exe"
    quota = [a.data for a in arts if a.kind == "ntfs_quota"]
    assert {q["owner_id"] for q in quota} == {1, 256} and any(q.get("sid_name") == "Administrators" for q in quota)


def test_non_ntfs_and_missing_reader_are_silent():
    class NoExtend:
        def stat(self, path):
            raise FileNotFoundError(path)

    assert list(ntfs_indexes.scan_ntfsindex(NoExtend(), [], [])) == []
    assert ntfs_indexes.read_index(object(), "/$Secure", "$SII", []) is None


@pytest.mark.integration
def test_scan_through_worker(tmp_path, capsys):
    _, raw = _fs(tmp_path)
    case = str(tmp_path / "c.noindex")
    assert main(["scan", str(raw), "--case", case, "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["artifacts"]["ntfsindex"] == 1 + 28 + 3 + 2
