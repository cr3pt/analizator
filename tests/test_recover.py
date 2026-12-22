# FILE: tests/test_recover.py
import base64
import hashlib
import importlib.util
import json
import os
import shutil
import stat
import subprocess

import pytest

from analizator.contracts.types import Artifact, FileEntry
from analizator.recover import CHUNK, KIND, RecoveryError, RecoveryWriter, recover_messages


def msg(seq, path, off, data=b"", last=False, **kw):
    return Artifact("worker.fs", KIND, path, None,
                    {"seq": seq, "inode": seq, "offset": off, "b64": base64.b64encode(data).decode(), "last": last, **kw})


def test_writer_happy_path_hashes_and_permissions(tmp_path):
    w = RecoveryWriter(str(tmp_path / "out"), 1 << 20, 1 << 20)
    assert w.feed(msg(1, "/a", 0, b"abc")) is None
    rec = w.feed(msg(1, "/a", 3, b"", last=True, size=3, mtime_ns=5))
    assert rec["file"] == "000001.bin" and rec["sha256"] == hashlib.sha256(b"abc").hexdigest()
    assert rec["mtime_ns"] == 5 and rec["error"] is None and "fd" not in rec and "written" not in rec
    p = tmp_path / "out" / "000001.bin"
    assert p.read_bytes() == b"abc" and stat.S_IMODE(p.stat().st_mode) == 0o400
    skipped = w.feed(msg(2, "/b", 0, last=True, error="metadata reused"))
    assert skipped["file"] is None and not (tmp_path / "out" / "000002.bin").exists()
    w.feed(msg(3, "/c", 0, b"xy"))
    w.close()
    assert w.records[-1]["error"] == "stream ended before the last chunk" and w.records[-1]["size"] == 2


@pytest.mark.parametrize("bad", [
    [msg(1, "/a", 1, b"x")],                                  # offset gap
    [msg(1, "/a", 0, b"x"), msg(1, "/b", 1, b"y")],           # path changed mid-file
    [msg(1, "/a", 0, b"x"), msg(2, "/b", 0, b"y")],           # previous file unfinished
    [msg(2, "/a", 0, last=True), msg(1, "/b", 0, last=True)],  # sequence goes back
    [msg(1, "/a", 0, b"x" * 11)],                             # over per-file limit
    [Artifact("worker.fs", KIND, "/a", None, {"seq": 1, "offset": 0, "b64": "@@", "last": True})],
    [Artifact("worker.fs", KIND, "/a", None, {"seq": "1", "offset": 0, "b64": ""})],
])
def test_writer_rejects_inconsistent_streams(tmp_path, bad):
    w = RecoveryWriter(str(tmp_path / "out"), 10, 100)
    with pytest.raises(RecoveryError):
        for m in bad:
            w.feed(m)


def test_writer_total_limit_and_no_overwrite(tmp_path):
    w = RecoveryWriter(str(tmp_path / "out"), 100, 5)
    w.feed(msg(1, "/a", 0, b"abcd"))
    with pytest.raises(RecoveryError):
        w.feed(msg(1, "/a", 4, b"ef"))
    with pytest.raises(FileExistsError):
        RecoveryWriter(str(tmp_path / "out"), 1, 1)


class FakeFs:
    fs_type = "fat"

    def __init__(self, files):
        self.files = files  # inode -> bytes or None (metadata reused)

    def deleted_size(self, inode):
        d = self.files[inode]
        return None if d is None else len(d)

    def read_inode(self, inode, off, size):
        return self.files[inode][off:off + size]


def test_recover_messages_chunks_and_skips():
    big = os.urandom(CHUNK + 10)
    fs = FakeFs({5: big, 6: None, 7: b"z" * (CHUNK + 30)})
    entries = [FileEntry("/live", 4, "file", 3), FileEntry("/_ig", 5, "file", len(big), False),
               FileEntry("/_reused", 6, "file", 9, False), FileEntry("/_large", 7, "file", CHUNK + 30, False),
               FileEntry("/_dir", 8, "dir", 0, False)]
    errors: list[str] = []
    out = list(recover_messages(fs, entries, CHUNK + 20, errors))
    assert errors == []
    by_file = [(m.source_path, m.data["offset"], m.data["last"], m.data.get("error")) for m in out]
    assert by_file[0][:3] == ("/_ig", 0, False) and by_file[1][:3] == ("/_ig", CHUNK, False)
    assert len(base64.b64decode(out[0].data["b64"])) == CHUNK
    w_err = [m.data["error"] for m in out if m.data["last"]]
    assert w_err == [None, "metadata reused", f"larger than {CHUNK + 20} bytes"]
    assert list(recover_messages(object(), entries, 40, errors)) == [] and "not supported" in errors[0]


@pytest.mark.integration
@pytest.mark.skipif(importlib.util.find_spec("pytsk3") is None, reason="pytsk3 not installed")
def test_recover_cli_on_fat_through_sandboxed_worker(tmp_path, capsys):
    if not all(shutil.which(t) for t in ("mkfs.vfat", "mcopy", "mdel")):
        pytest.skip("mtools/dosfstools missing")
    from analizator.audit import verify
    from analizator.casedb import CaseDB
    from analizator.cli import main

    img = str(tmp_path / "fat.img")
    with open(img, "wb") as fh:
        fh.truncate(8 << 20)
    subprocess.run(["mkfs.vfat", img], check=True, capture_output=True)
    payload = os.urandom(700_000)  # > one chunk
    (tmp_path / "p.bin").write_bytes(payload)
    (tmp_path / "keep.txt").write_bytes(b"live")
    for name in ("p.bin", "keep.txt"):
        subprocess.run(["mcopy", "-i", img, str(tmp_path / name), f"::/{name}"], check=True)
    subprocess.run(["mdel", "-i", img, "::/p.bin"], check=True)
    before = hashlib.sha256(open(img, "rb").read()).hexdigest()
    case = str(tmp_path / "case.noindex")
    assert main(["recover", img, "--case", case, "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    (rec,) = out["files"]
    assert rec["path"] == "/_.bin" and rec["sha256"] == hashlib.sha256(payload).hexdigest()
    got = os.path.join(case, out["out"], rec["file"])
    assert open(got, "rb").read() == payload and stat.S_IMODE(os.stat(got).st_mode) == 0o400
    manifest = os.path.join(case, out["out"], "manifest.json")
    assert json.load(open(manifest))["files"][0]["sha256"] == rec["sha256"]
    events = [json.loads(x)["event"] for x in open(os.path.join(case, "audit.jsonl"))]
    assert [e["action"] for e in events] == ["recover_start", "recover_done"] and verify(f"{case}/audit.jsonl").ok
    assert events[0]["details"]["sandbox"] != "none (in-process)"
    assert events[1]["sha256"] == hashlib.sha256(open(manifest, "rb").read()).hexdigest()
    (art,) = CaseDB(os.path.join(case, "case.db")).artifacts("recovered_file")
    assert art["data"]["exported_to"] == f"{out['out']}/{rec['file']}"
    assert hashlib.sha256(open(img, "rb").read()).hexdigest() == before


def _deleted_ntfs(bitmap, runs, *, resident=False):
    from types import SimpleNamespace as NS
    from unittest.mock import Mock

    from analizator.fs.tsk import TskFileSystem

    class Attr:
        info = NS(name=None, type=128, size=1536, flags=5 if resident else 3)

        def __iter__(self):
            return iter(NS(offset=o, addr=a, len=n, flags=f) for o, a, n, f in runs)

    class Deleted:
        info = NS(meta=NS(flags=2, size=1536))

        def __iter__(self):
            return iter([Attr()])

    fs = object.__new__(TskFileSystem)
    fs.fs_type = "ntfs"
    fs._tsk = NS(TSK_FS_META_FLAG_UNALLOC=2, TSK_FS_ATTR_TYPE_NTFS_DATA=128,
                 TSK_FS_ATTR_RES=4, TSK_FS_ATTR_NONRES=2)
    fs._fs = NS(info=NS(block_count=24, block_size=512), open_meta=lambda inode: NS(read_random=fs.read) if inode == 6 else Deleted())
    fs.read = Mock(side_effect=lambda off, n: bitmap[off:off + n])
    fs.read_inode = Mock(return_value=b"x" * 1536)
    return fs


@pytest.mark.parametrize("bitmap,runs", [
    (b"\x80\0\0", [(0, 7, 3, 0)]),
    (b"\0\x01\0", [(0, 7, 3, 0)]),
    (b"\0\0\x04", [(0, 7, 2, 0), (2, 18, 1, 0)]),
    (b"\0", [(0, 7, 3, 0)]),
    (bytes(3), [(0, 22, 3, 0)]),
    (bytes(3), [(0, 7, 2, 0)]),
    (bytes(3), [(0, 7, 3, 1)]),
    (bytes(3), []),
])
def test_ntfs_recovery_checks_all_runs_before_read(bitmap, runs):
    fs = _deleted_ntfs(bitmap, runs)
    entry = FileEntry("/lost", 42, "file", 1536, False)
    result, = recover_messages(fs, [entry], CHUNK, [])
    assert result.data["last"] and result.data["error"] and not result.data["b64"]
    fs.read_inode.assert_not_called()


@pytest.mark.parametrize("resident", [True, False])
def test_ntfs_recovery_free_or_resident(resident):
    fs = _deleted_ntfs(b"\x7f\xfc\xff", [(0, 7, 3, 0)], resident=resident)
    entry = FileEntry("/lost", 42, "file", 1536, False)
    data, end = recover_messages(fs, [entry], CHUNK, [])
    assert end.data["error"] is None and data.data["b64"]
    assert fs.read.called != resident


def test_ntfs_sparse_runs_and_bitmap_failure():
    fs = _deleted_ntfs(b"\xff\xfe\xff", [(0, 0, 2, 2), (2, 8, 1, 0)])
    entry = FileEntry("/lost", 42, "file", 1536, False)
    _, end = recover_messages(fs, [entry], CHUNK, [])
    assert end.data["error"] is None
    fs.read_inode.reset_mock()
    fs.read.side_effect = OSError("bitmap unavailable")
    skipped, = recover_messages(fs, [entry], CHUNK, [])
    assert "bitmap unavailable" in str(skipped.data["error"])
    fs.read_inode.assert_not_called()


def test_bitmap_chunk_boundary():
    from io import BytesIO
    from types import SimpleNamespace

    from analizator.fs.tsk_alloc import _check_free

    data = bytes(65536) + b"\x02"
    stream = BytesIO(data)

    def read(off, n):
        assert n <= 65536
        stream.seek(off)
        return stream.read(n)

    bitmap = SimpleNamespace(read_random=read)
    _check_free(bitmap, 1, 65536 * 8 + 1)
    with pytest.raises(ValueError, match="allocated clusters"):
        _check_free(bitmap, 1, 65536 * 8 + 2)
