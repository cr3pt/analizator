# FILE: tests/test_apfs_real.py
"""T-010b validation on a REAL APFS image (opt-in). Build one on macOS with
scripts/make_apfs_fixture.sh, then: ANALIZATOR_TEST_APFS=<file.cdr> pytest -m integration ..."""
import hashlib
import importlib.util
import os

import pytest

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not os.environ.get("ANALIZATOR_TEST_APFS")
                       or importlib.util.find_spec("pyfsapfs") is None,
                       reason="set ANALIZATOR_TEST_APFS and install libfsapfs-python"),
]


def _sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def test_apfs_listing_read_and_xattr_through_worker():
    from analizator.contracts.types import FileEntry
    from analizator.fs.apfs import ApfsFileSystem, is_apfs
    from analizator.fsbackend import WorkerFs
    from analizator.imageio import open_image
    from analizator.partitions import scan

    path = os.environ["ANALIZATOR_TEST_APFS"]
    before = _sha(path)
    with open_image(path) as img:
        part = next(p for p in scan(img).partitions if is_apfs(img, p.offset))
        got: list[FileEntry] = []
        fs = WorkerFs(img, part)
        fs.walk("/", True, got.append)
        assert fs.fs_type == "apfs"
        paths = {e.path for e in got}
        assert {"/hello.txt", "/docs/zolw-żółw.txt"} <= paths
        local = ApfsFileSystem(img, part.offset, part.length)
        assert local.read("/hello.txt", 0, 100) == b"hello apfs\n"
        assert local.xattrs("/hello.txt")["com.apple.quarantine"].startswith(b"0081;")
        hello = next(e for e in got if e.path == "/hello.txt")
        assert hello.mtime_ns and hello.btime_ns and local.added_time_ns("/hello.txt")
    assert _sha(path) == before
