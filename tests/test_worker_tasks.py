# FILE: tests/test_worker_tasks.py
import io
import json
import os
import subprocess
import sys

import pytest

from analizator.commands_fs import digests_from
from analizator.contracts.types import Artifact, FileEntry
from analizator.ipc.frames import read_frame
from analizator.ipc.messages import WORKER_TO_PARENT, ArtifactMsg, EntryMsg, ErrorMsg, decode
from analizator.worker.client import Channel, RemoteImage
from analizator.worker.limits import Limits
from analizator.worker.supervisor import run_worker, sandbox_mode
from analizator.worker.tasks import fs as task

SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX workers only")
TREE = {"/a.txt": b"hello", "/d": None, "/d/x.bin": b"MZ" + bytes(58) + (0x80).to_bytes(4, "little")}


class FakeFs:
    fs_type = "fake"

    def __init__(self, image, part):
        self.errors = ["fs warning"]
        self.size = part.length

    def walk(self, path="/"):
        for p, data in TREE.items():
            if p.startswith(path.rstrip("/") + "/"):
                yield FileEntry(p, 1, "dir" if data is None else "file", len(data or b""), True, 5)

    def read(self, path, offset, size):
        return TREE[path][offset:offset + size]

    def stat(self, path):
        return FileEntry(path, 1, "file", len(TREE[path]), True, 5)


def messages(buf: bytes):
    stream, out = io.BytesIO(buf), []
    while (raw := read_frame(stream)) is not None:
        out.append(decode(raw, WORKER_TO_PARENT))
    return out


def run_task(params):
    out = io.BytesIO()
    task.run(Channel(io.BytesIO(), out), task.validate(params), fs_factory=FakeFs)
    return messages(out.getvalue())


@pytest.mark.parametrize("bad", [
    None, [], {"op": "walk"}, {"op": "rm", "size": 1}, {"op": "walk", "size": -1},
    {"op": "walk", "size": 1, "path": "rel"}, {"op": "scan", "size": 1, "detectors": ["clamav"]},
    {"op": "scan", "size": 1, "detectors": ["launchd", "launchd"]}, {"op": "walk", "size": 1, "x": 1},
    {"op": "walk", "size": True and 1, "recursive": "yes"},
])
def test_validate_rejects_bad_params(bad):
    with pytest.raises(task.TaskParamsError):
        task.validate(bad)


def test_walk_streams_meta_entries_and_errors():
    msgs = run_task({"op": "walk", "size": 10})
    assert isinstance(msgs[0], ArtifactMsg) and msgs[0].artifact.data == {"fs_type": "fake"}
    assert [m.entry.path for m in msgs if isinstance(m, EntryMsg)] == ["/a.txt", "/d", "/d/x.bin"]
    assert msgs[-1] == ErrorMsg(None, "fs warning")


def test_walk_children_only():
    msgs = run_task({"op": "walk", "size": 10, "path": "/d", "recursive": False})
    assert [m.entry.path for m in msgs if isinstance(m, EntryMsg)] == ["/d/x.bin"]


def test_scan_and_digests():
    arts = [m.artifact for m in run_task({"op": "scan", "size": 1, "detectors": ["signatures"]})
            if isinstance(m, ArtifactMsg)]
    assert [(a.kind, a.source_path, a.data["severity"]) for a in arts[1:]] == [
        ("extension_mismatch", "/d/x.bin", "high")]
    digs = [m.artifact for m in run_task({"op": "digests", "size": 1}) if isinstance(m, ArtifactMsg)][1:]
    assert {a.source_path for a in digs} == {"/a.txt", "/d/x.bin"}
    d = digests_from(next(a for a in digs if a.source_path == "/a.txt"))
    assert d is not None and d.md5 == "5d41402abc4b2a76b9719d911017c592" and d.size == 5


@pytest.mark.parametrize("data", [
    {"size": 1, "md5": "x" * 32, "sha1": "0" * 40, "sha256": "0" * 64},
    {"size": True, "md5": "0" * 32, "sha1": "0" * 40, "sha256": "0" * 64},
    {"size": 1, "md5": "0" * 31, "sha1": "0" * 40, "sha256": "0" * 64},
    {"size": 1, "md5": "0" * 32, "sha1": "0" * 40},
])
def test_digests_from_rejects_malformed_worker_data(data):
    assert digests_from(Artifact("detect.hashlist", "file_digest", "/p", None, data)) is None


def test_remote_image_chunks_reads():
    class Ch:
        calls: list[tuple[int, int]] = []

        def read(self, offset, length):
            self.calls.append((offset, length))
            return bytes(length)

    ch = Ch()
    img = RemoteImage(ch, size=3 << 20)  # type: ignore[arg-type]
    assert len(img.read_at(10, 3 << 20)) == (3 << 20) - 10
    assert all(n <= 1 << 20 for _, n in ch.calls) and img.read_at(3 << 20, 5) == b""



def test_remote_image_caches_small_reads_across_window_edges():
    blob = bytes(range(256)) * 5000  # 1.28 MB, not a multiple of the window

    class Ch:
        def __init__(self):
            self.calls: list[tuple[int, int]] = []

        def read(self, offset, length):
            self.calls.append((offset, length))
            return blob[offset:offset + length]

    ch = Ch()
    img = RemoteImage(ch, size=len(blob), window=4096, cache_windows=2)  # type: ignore[arg-type]
    for off, n in [(0, 10), (4090, 20), (5, 100), (len(blob) - 7, 50)]:
        assert img.read_at(off, n) == blob[off:off + n]
    assert ch.calls[:2] == [(0, 4096), (4096, 4096)]
    assert ch.calls[2] == (len(blob) - len(blob) % 4096, len(blob) % 4096)
    before = len(ch.calls)
    img.read_at(len(blob) - 3, 3)
    assert len(ch.calls) == before  # cache hit
    img.read_at(4100, 1)  # window 4096 was evicted by the LRU (capacity 2) -> refetch
    assert ch.calls[-1] == (4096, 4096)
    with pytest.raises(ValueError):
        RemoteImage(ch, size=1, window=0)  # type: ignore[arg-type]

@posix_only
def test_supervisor_streams_and_rejects_unexpected_entries(tmp_path):
    (tmp_path / "w_entries.py").write_text(
        "from analizator.ipc.frames import write_frame\n"
        "from analizator.ipc.messages import *\n"
        "from analizator.contracts.types import FileEntry\n"
        "def main(inp, out, params):\n"
        "    write_frame(out, encode(Hello('w', '1')))\n"
        "    for i in range(params['n']):\n"
        "        write_frame(out, encode(EntryMsg(FileEntry(f'/f{i}', i, 'file', 0))))\n"
        "    write_frame(out, encode(Done(params['n'])))\n"
        "    return 0\n")
    got: list[FileEntry] = []
    path = [str(tmp_path), SRC]
    res = run_worker("w_entries", Limits(wall_seconds=20.0), lambda r: b"", extra_pythonpath=path,
                     params={"n": 3}, on_entry=got.append)
    assert res.status == "ok" and [e.path for e in got] == ["/f0", "/f1", "/f2"]
    res = run_worker("w_entries", Limits(wall_seconds=20.0), lambda r: b"", extra_pythonpath=path,
                     params={"n": 1})
    assert res.status == "protocol" and "entry" in res.detail


@posix_only
def test_bootstrap_rejects_non_object_params():
    proc = subprocess.run(
        [sys.executable, "-P", "-m", "analizator.worker.bootstrap", Limits().to_json(), "json",
         json.dumps([1])], env={"PYTHONPATH": SRC, "PATH": os.environ.get("PATH", "")},
        capture_output=True, timeout=30, check=False)
    assert proc.returncode == 2 and b"params" in proc.stderr


def test_sandbox_mode_names():
    assert sandbox_mode("linux") == "landlock+seccomp"
    assert sandbox_mode("darwin") == "seatbelt"
    assert sandbox_mode("win32") == "appcontainer+job"


def test_read_and_stat_ops_on_fake_fs():
    msgs = run_task({"op": "read", "size": 1, "path": "/a.txt", "offset": 1, "length": 3})
    art = [m.artifact for m in msgs if isinstance(m, ArtifactMsg)][-1]
    assert art.kind == "file_data" and art.data == {"offset": 1, "b64": "ZWxs"}
    msgs = run_task({"op": "stat", "size": 1, "path": "/a.txt"})
    assert [m.entry.path for m in msgs if isinstance(m, EntryMsg)] == ["/a.txt"]
    with pytest.raises(task.TaskParamsError):
        task.validate({"op": "read", "size": 1, "length": (1 << 20) + 1})


@pytest.mark.parametrize("data", [
    {"offset": 0, "b64": "!!!"}, {"offset": 5, "b64": "YQ=="}, {"offset": 0, "b64": "YWJjZGVm"},
    {"offset": 0},
])
def test_worker_fs_read_rejects_malformed_replies(monkeypatch, data):
    from analizator import fsbackend
    from analizator.contracts.types import Partition
    from analizator.worker import supervisor

    def fake_run_worker(module, limits, handler, *, on_artifact=None, **kw):
        on_artifact(Artifact("worker.fs", "file_data", "/p", None, data))
        return supervisor.WorkerResult("ok")

    monkeypatch.setattr(supervisor, "run_worker", fake_run_worker)

    class Img:
        def info(self):
            return type("I", (), {"size": 100})()

        def read_at(self, o, n):
            return bytes(n)

    fs = fsbackend.WorkerFs(Img(), Partition(0, 0, 100, "none", ""))
    with pytest.raises(fsbackend.WorkerFailed):
        fs.read("/p", 0, 4)
