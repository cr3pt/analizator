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
