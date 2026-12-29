"""Filesystem scan policy, large result framing and parser coverage."""
import io
import struct
import sys
from pathlib import Path

import pytest

from analizator.artifacts.evtx_binxml import Node
from analizator.artifacts.evtx_file import to_event
from analizator.contracts.types import Artifact, FileEntry
from analizator.fsbackend import FS_LIMITS, PREVIEW_LIMITS
from analizator.ipc.frames import MAX_FRAME, FrameError, read_frame, write_frame
from analizator.ipc.messages import WORKER_TO_PARENT, ArtifactMsg, decode, encode
from analizator.plugins.standard.windows_activity import scan_activity
from analizator.worker.limits import Limits, rlimit_plan
from analizator.worker.supervisor import run_worker


def test_scan_has_no_fixed_kill_thresholds():
    assert Limits.from_json(FS_LIMITS.to_json()) == FS_LIMITS
    assert FS_LIMITS.max_artifacts is FS_LIMITS.wall_seconds is FS_LIMITS.cpu_seconds is None
    assert FS_LIMITS.stream_results and not FS_LIMITS.enforce_memory
    for platform in ("linux", "darwin"):
        plan = {key for key, _, _ in rlimit_plan(FS_LIMITS, platform)}
        assert not {"RLIMIT_CPU", "RLIMIT_AS"} & plan
        assert {"RLIMIT_NPROC", "RLIMIT_FSIZE", "RLIMIT_NOFILE"} <= plan
    assert PREVIEW_LIMITS.enforce_memory and PREVIEW_LIMITS.wall_seconds


def test_segmented_unicode_and_following_result():
    obj = encode(ArtifactMsg(Artifact("m", "k", "/" * 5000, data={"value": "ą😀" * 4000})))
    buf = io.BytesIO()
    write_frame(buf, obj, 127, results=True)
    write_frame(buf, {"type": "done"})
    buf.seek(0)
    actual = decode(read_frame(buf, 127, results=True), WORKER_TO_PARENT, results=True)
    assert actual.artifact.data == obj["data"]
    assert read_frame(buf) == {"type": "done"}
    with pytest.raises(FrameError):
        read_frame(io.BytesIO(buf.getvalue()[:300]), 127, results=True)
    with pytest.raises(FrameError):
        read_frame(io.BytesIO(struct.pack(">I", (1 << 31) | 126)), 127, results=True)
    with pytest.raises(FrameError):
        write_frame(io.BytesIO(), {"type": "read", "body": "x" * 200}, 127, results=True)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX synthetic pipe harness")
def test_large_result_is_one_callback_and_errors_survive(tmp_path):
    # Synthetic producer only. Exercise bootstrap, OS pipes, supervisor and callback.
    (tmp_path / "synthetic_results.py").write_text("""
from analizator.worker.client import Channel
from analizator.contracts.types import Artifact, FileEntry
def main(inp, out):
    ch = Channel(inp, out)
    ch.hello("synthetic_results", "1")
    ch.artifact(Artifact("m", "k", "/p", data={"value": "z" * 9000000 + "tail"}))
    for i in range(1001):
        ch.error(str(i))
    ch.error("x" * 5000 + "tail")
    ch.entry(FileEntry("/" + "a" * 8000, 1, "file", 123))
    ch.artifact(Artifact("m", "next", "/p"))
    ch.done()
    return 0
""")
    seen, entries = [], []
    result = run_worker("synthetic_results", FS_LIMITS, lambda request: b"", sandbox=False,
                        extra_pythonpath=[str(tmp_path), str(Path(__file__).resolve().parents[1] / "src")],
                        on_artifact=seen.append, on_entry=entries.append)
    assert result.status == "ok", result
    assert [a.kind for a in seen] == ["k", "next"]
    assert len(seen[0].data["value"]) > 2 * MAX_FRAME
    assert seen[0].data["value"] == "z" * 9000000 + "tail"
    assert entries[0].path == "/" + "a" * 8000
    assert len(result.errors) == 1002 and result.errors[-1].endswith("tail")


def test_evtx_keeps_late_fields_and_fulltext():
    children = [Node("Data", {"Name": f"K{i}"}, ["x" * 500]) for i in range(201)]
    children.append(Node("Data", {"Name": "Last"}, ["z" * 5000 + "needle"]))
    ev = to_event(Node("Event", children=[Node("System"), Node("EventData", children=children)]))
    assert ev["fields"]["Last"].endswith("needle")
    assert len(ev["fields"]) == 202 and "needle" in ev["source_values_v1"]


def test_activity_reads_shortcut_after_old_file_cap():
    raw = b"[InternetShortcut]\nURL=https://example.test/" + b"x" * 70000

    class Files:
        def read(self, path, offset, count):
            if path == "/tail.url":
                return raw
            return b"?"

    entries = [FileEntry(f"/{i}.lnk", i, "file", 1) for i in range(10000)]
    entries.append(FileEntry("/tail.url", 10000, "file", len(raw)))
    errors = []
    hit, = scan_activity(Files(), entries, errors)
    assert hit.data["target_host"] == "example.test"
    assert len(errors) == 10000 and "/9999.lnk" in errors[-1]


@pytest.mark.parametrize("stream", [False, True])
def test_parallel_results_keep_large_records_and_all_warnings(stream):
    from analizator.parallel_digests import run_ordered
    from analizator.worker.digest_batch import unpack

    path = "/" + "a" * 8000
    received = []

    def walk(take):
        take(FileEntry(path, 1, "file", 123))
        return ["walk"]

    def scan(get, take, ack):
        while batch := get():
            entry, = unpack(batch, None)
            take(Artifact("windows.evtx", "event", entry.path, data={"value": "a" * (5 << 20)}))
            ack({"warnings": [], "overflow": False})
        return [str(i) for i in range(1001)]

    errors = run_ordered(workers=2, max_size=None, module="windows.evtx", step="evtx",
                         walk=walk, engine=scan, sink=received.append, progress=lambda _: None, stream_results=stream)
    assert len(received) == 1 and len(received[0].data["value"]) == 5 << 20
    assert "walk" in errors and "1000" in errors
