"""R7.4 control cases. Never relax worker isolation for an integration run."""
import hashlib
import json
import sys
from contextlib import nullcontext
from types import SimpleNamespace

import psutil
import pytest

from scripts import benchmark_full_scan as bench


def test_public_input_pinned_before_scan(tmp_path, monkeypatch):
    image, _ = bench.prepare(tmp_path)
    assert hashlib.sha256(image.read_bytes()).hexdigest() == bench.IMAGE_SHA
    monkeypatch.setattr(bench.gzip, "decompress", lambda _: b"wrong")
    with pytest.raises(ValueError, match="unexpected public image"):
        bench.prepare(tmp_path)


def test_require_independent_hash_and_alert_references():
    summary = {"status": "complete", "errors": 0}
    result = dict(detectors=("signatures",), files=[
        (b"/a_directory/a_file", 13, 53, 1, "unknown", bench.KNOWN),
        (b"/passwords.txt", 14, 10, 1, "text", bench.IOC)],
        routes=[("signatures",)], known=[("/a_directory/a_file", bench.KNOWN, '["nsrl"]')],
        artifacts=[("detect.hashlist", "ioc_hash_match", "/passwords.txt", None,
                    json.dumps({"sha256": bench.IOC}), "[]")])
    bench.validate(summary, result)
    for key in result:
        with pytest.raises(ValueError):
            bench.validate(summary, {**result, key: []})
    with pytest.raises(ValueError):
        bench.validate({**summary, "errors": 1}, result)


def test_reused_pid_and_exited_workers():
    def worker(pid, created, cpu, rss):
        return SimpleNamespace(pid=pid, oneshot=nullcontext, create_time=lambda: created,
                               cpu_times=lambda: SimpleNamespace(user=cpu, system=0.25),
                               memory_info=lambda: SimpleNamespace(rss=rss))

    def gone():
        raise psutil.NoSuchProcess(2)

    samples = bench.Samples()
    samples.observe([worker(1, 10, 1, 100), worker(2, 20, 1, 200)])
    samples.observe([SimpleNamespace(oneshot=gone), worker(1, 10, 2, 120)])
    samples.observe([worker(1, 30, 0, 100)])
    assert samples.peak == 300
    assert sum(samples.cpu.values()) == 3.75


def test_measure_requires_successful_worker_sample():
    child = "import time; time.sleep(.4)"
    cmd = f"import subprocess,sys; subprocess.check_call([sys.executable,'-c',{child!r}]); print('{{}}')"
    result, report = bench.measure([sys.executable, "-c", cmd])
    assert result == {}
    assert report["workers_seen"] == 1
    assert report["sampled_workers_peak_rss_bytes"] > 0
    with pytest.raises(RuntimeError, match="isolated scan failed"):
        bench.measure([sys.executable, "-c", "raise SystemExit(1)"])
    with pytest.raises(RuntimeError, match="no worker samples"):
        bench.measure([sys.executable, "-c", "print('{}')"])


def test_compare_rejects_different_routes(tmp_path, monkeypatch):
    monkeypatch.setattr(bench, "check", lambda *args: [])
    monkeypatch.setattr(bench, "measure", lambda cmd: ({"status": "complete"}, {}))
    monkeypatch.setattr(bench, "validate", lambda *args: None)
    results = iter([{"routes": ["done"]}, {"routes": ["skipped"]}])
    monkeypatch.setattr(bench, "snapshot", lambda case: next(results))
    with pytest.raises(ValueError, match="differ in routes"):
        bench.compare(tmp_path / "python", tmp_path / "rust")
