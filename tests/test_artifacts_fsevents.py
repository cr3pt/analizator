# FILE: tests/test_artifacts_fsevents.py
import gzip
import random
import struct

import pytest

from analizator.contracts.types import FileEntry
from analizator.plugins.standard.macos_fsevents import FsEventsError, gunzip, records, scan_fsevents

LOG = "/System/Volumes/Data/.fseventsd/00000000001a2b3c"


def rec(path, eid, flags, version, node=0):
    out = path.encode() + b"\x00" + struct.pack("<QI", eid, flags)
    if version >= 2:
        out += struct.pack("<Q", node)
    if version == 3:
        out += struct.pack("<I", 0)
    return out


def page(version, *recs):
    body = b"".join(recs)
    return f"{version}SLD".encode() + bytes(4) + struct.pack("<I", 12 + len(body)) + body


class FakeFs:
    def __init__(self, files):
        self.files = files

    def read(self, path, offset, size):
        return self.files[path][offset : offset + size]


def run(files):
    entries = [FileEntry(p, i, "file", len(b), mtime_ns=1_700_000_000 * 10**9) for i, (p, b) in enumerate(files.items())]
    errors = []
    return list(scan_fsevents(FakeFs(files), entries, errors)), errors


def test_all_versions_and_flags():
    data = (page(1, rec("Users/a/x.sh", 10, 0x00800001, 1))
            + page(2, rec("private/tmp/evil", 11, 0x00800002, 2, 77))
            + page(3, rec("Applications/A.app", 12, 0x01000080, 3, 99), rec("Volumes/USB", 13, 0x2000000, 3)))
    rs = list(records(data))
    assert [(r["path"], r["event_id"], r["version"]) for r in rs] == [
        ("/Users/a/x.sh", 10, 1), ("/private/tmp/evil", 11, 2), ("/Applications/A.app", 12, 3), ("/Volumes/USB", 13, 3)]
    assert rs[0]["flag_names"] == ["Created", "IsFile"] and "node_id" not in rs[0]
    assert rs[1]["flag_names"] == ["Removed", "IsFile"] and rs[1]["node_id"] == 77
    assert rs[2]["flag_names"] == ["DirectoryCreated", "IsDirectory"] and rs[3]["flag_names"] == ["Mount"]


def test_scan_gzip_files_and_errors():
    good = gzip.compress(page(2, rec("a", 1, 0x1000000, 2)))
    files = {LOG: good, "/.fseventsd/fseventsd-uuid": b"x", "/.fseventsd/00000000000000ff": b"not gzip",
             "/.fseventsd/0000000000000100": gzip.compress(page(2, rec("a", 1, 0, 2))[:-3])}
    arts, errors = run(files)
    assert [(a.source_path, a.data["path"], a.data["time_source"]) for a in arts] == [(LOG, "/a", "log_file_mtime")]
    assert arts[0].timestamp_ns == 1_700_000_000 * 10**9 and len(errors) == 2
    assert any("gzip" in e for e in errors) and any("bad page size" in e or "truncated" in e for e in errors)


def test_decompression_bomb_limited():
    with pytest.raises(FsEventsError, match="larger than"):
        gunzip(gzip.compress(bytes(1 << 20)), limit=1 << 16)


def test_mutation_fuzz():
    rng = random.Random(5)
    base = page(3, *(rec(f"dir/f{i}", i, rng.getrandbits(32), 3, i) for i in range(20)))
    for _ in range(3000):
        data = bytearray(base)
        for _ in range(rng.randint(1, 6)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        try:
            list(records(bytes(data)))
        except FsEventsError:
            pass


def test_scan_handles_consecutive_gzip_members_and_incomplete_second_page():
    one = page(2, rec("first", 1, 0, 2))
    two = page(2, rec("second", 2, 0, 2))
    arts, errors = run({LOG: gzip.compress(one) + gzip.compress(two)})
    assert [a.data["path"] for a in arts] == ["/first", "/second"] and not errors
    arts, errors = run({LOG: gzip.compress(one) + gzip.compress(two[:-1])})
    assert [a.data["path"] for a in arts] == ["/first"]
    assert LOG in errors[0] and "truncated" in errors[0]
