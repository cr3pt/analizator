import io
from unittest.mock import Mock

import pytest

from analizator import scan_activity
from analizator.contracts.types import Artifact, FileEntry
from analizator.ipc.frames import write_frame
from analizator.ipc.messages import ArtifactMsg, Done, Hello, encode
from analizator.plugins.standard.signatures import scan_signatures
from analizator.worker.limits import Limits
from analizator.worker.supervisor import _pump, _Sinks


def test_detector_reports_only_eligible_file_and_only_during_work(tmp_path):
    emitted = []
    fs = Mock()
    eligible = FileEntry("/test.pdf", 1, "file", 100, allocated=True)
    ineligible = FileEntry("/dir", 2, "dir", 100, allocated=True)
    with scan_activity.make_gate(str(tmp_path / "control")) as gate:
        activity = scan_activity.Activity(gate, emitted.append)
        fs.read_header.return_value = b"%PDF-1.6"
        list(scan_signatures(fs, [ineligible, eligible], activity=activity))
        assert not emitted and gate[:] == b"\0"
        gate[0] = 15
        fs.read_header.side_effect = lambda *_: (
            b"%PDF-1.6" if emitted[-1]["path"] == eligible.path else pytest.fail("not active"))
        list(scan_signatures(fs, [ineligible, eligible], activity=activity))
        assert [x["path"] for x in emitted] == ["/test.pdf", ""]
        assert [x["engine"] for x in emitted] == ["signatures", "signatures"]
        assert gate[:] == b"\x0f" and (tmp_path / "control").read_bytes() == b"\x0f"
        gate[0] = 0
        with activity.span("signatures", "/hidden.pdf"):
            pass
        assert [x["path"] for x in emitted] == ["/test.pdf", ""]


def test_inflight_event_is_not_forwarded_after_close_and_lane_is_cleared(tmp_path, monkeypatch, capsys):
    path = str(tmp_path / "gui")
    monkeypatch.setenv(scan_activity.GATE_ENV, path)
    prefix = "files-" + "0" * 32 + ":"
    monkeypatch.setenv(scan_activity.CHANNEL, prefix)
    with scan_activity.make_gate(path) as gui:
        lane = scan_activity.Controller(str(tmp_path / "lane"))
        gui[0] = 1
        lane.sync()
        data = {"engine": "clamav", "path": "/test", "generation": 1}
        lane.emit(123, data)
        first = capsys.readouterr().err
        assert scan_activity.decode(first.removeprefix(prefix)) == {"lane": 123, "event": data}
        gui[0] = 0
        lane.emit(123, {**data, "path": "/closed"})
        assert capsys.readouterr().err == ""
        lane.sync()
        assert lane.local[0] == 0
        gui[0] = 2
        lane.sync()
        lane.last = -100
        lane.emit(123, {**data, "generation": 2})
        capsys.readouterr()
        lane.close(123)  # worker crash or exit, even if it did not send its own clear
        assert scan_activity.decode(capsys.readouterr().err.removeprefix(prefix))["event"]["path"] == ""


def test_progress_is_bounded_and_never_treated_as_an_artifact(monkeypatch):
    monkeypatch.setattr(scan_activity, "MAX_EVENTS", 2)
    proc = Mock(stdout=io.BytesIO(), stdin=io.BytesIO(), pid=42)
    guard, activity = Mock(), Mock()
    update = ArtifactMsg(Artifact("worker.fs", scan_activity.KIND, "/", None, {
        "engine": "yara", "path": "/test", "generation": 1,
    }))
    for message in (Hello("test", "1"), update, update, update, Done()):
        write_frame(proc.stdout, encode(message))
    proc.stdout.seek(0)
    arts, _, _, done, detail = _pump(proc, guard, Limits(), _Sinks(Mock()), activity)
    assert arts == [] and not done and "excessive" in detail
    assert activity.emit.call_count == 2
    guard.kill.assert_called_once_with("protocol")
