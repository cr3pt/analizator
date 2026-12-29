import json
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from analizator import commands_fs
from analizator.cli import main
from analizator.contracts.types import Partition
from analizator.detect.clamav_lib import ClamAVUnavailable
from analizator.gui import jobs


def test_preflight_marker_is_opt_in_and_before_case_write(tmp_path, capsys, monkeypatch):
    def fail(*_args):
        raise ClamAVUnavailable("private ClamAV incomplete")

    monkeypatch.setattr(commands_fs, "_clamav", fail)
    case = tmp_path / "test.noindex"
    args = ["scan", "--case", str(case), str(tmp_path / "disk.raw"), "--clamav", "installed"]
    assert main(args) != 0
    assert "clamav-preflight-failed" not in capsys.readouterr().out
    assert main([*args, "--gui-clamav-preflight", "current-job"]) != 0
    assert capsys.readouterr().out.strip() == 'clamav-preflight-failed: "current-job"'
    assert not case.exists()


def test_fallback_is_partial_and_audited(tmp_path, capsys):
    case, image = tmp_path / "case.noindex", tmp_path / "disk.raw"
    image.write_bytes(bytes(16384))

    def scan(dets, *_args, **_kwargs):
        assert dets == ["one"]
        return []

    fs = SimpleNamespace(fs_type="mock", scan=scan)
    with (patch.object(commands_fs, "opened", return_value=nullcontext((None, fs, Partition(0, 0, 16384, "none", "")))),
          patch.object(commands_fs, "SCAN_DETECTORS", [("one", "one")])):
        assert main(["scan", "--case", str(case), str(image), "--gui-clamav-skipped", "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "partial"
    expected = {"clamav": "preflight_failed"}
    assert result["skipped_detectors"] == expected
    events = [json.loads(line)["event"] for line in (case / "audit.jsonl").read_text().splitlines()]
    assert [e["details"]["skipped_detectors"] for e in events if e["action"] in ("scan_start", "scan_done")] == [
        expected, expected,
    ]


@pytest.mark.parametrize("response", ["matching", "cancelled", "stale"])
def test_gui_requires_current_failure_and_waits_for_ack(tmp_path, response):
    pytest.importorskip("PySide6")
    from analizator.gui.app import MainWindow

    target = jobs.Target(str(tmp_path / "image.raw"))
    state = []

    def background(job, _complete, *, intercept=None):
        state.append(job.args)
        if intercept is not None:
            token = job.args[job.args.index("--gui-clamav-preflight") + 1]
            if response == "stale":
                token = "stale"
            bg = SimpleNamespace(job=job, output=["clamav-preflight-failed: " + json.dumps(token), "package incomplete"])
            assert intercept(bg, -2 if response == "cancelled" else 1) == (response == "matching")
        return 0

    win = SimpleNamespace(case=SimpleNamespace(dir=tmp_path), target=lambda: target, scanning=False,
                          examiner=None, tz=None, run_background=background, _error=state.append,
                          files=SimpleNamespace(session=None))
    assert MainWindow.run_scan(win, [], clamav="installed") == 0
    if response == "matching":
        assert len(state) == 3 and "OK" in state[1]
        assert "--gui-clamav-skipped" in state[2] and "--clamav" not in state[2]
        assert target.image in state[2]
    else:
        assert len(state) == 1
