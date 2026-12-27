from contextlib import nullcontext
from types import SimpleNamespace

import psutil

from analizator.gui.scan_health import ScanHealth


def test_samples_parallel_processes_and_does_not_confuse_cpu_with_progress(monkeypatch):
    class Process:
        def __init__(self, pid, born):
            self.pid, self.born, self.consumed = pid, born, 0.0
            self.children_list = []

        def children(self, *, recursive):
            assert recursive
            return self.children_list

        def create_time(self):
            return self.born

        def cpu_times(self):
            return SimpleNamespace(user=self.consumed, system=0)

        def oneshot(self):
            return nullcontext()

    root = Process(1, 0)
    first, second = Process(2, 0), Process(3, 0)
    root.children_list = [first, second]
    monkeypatch.setattr(psutil, "Process", lambda _pid: root)
    now = [0.0]
    health = ScanHealth(lambda: now[0])
    now[0] = 125
    health.sample(1)
    assert health.children == 2 and health.state() == "unknown"
    now[0] += 5
    first.consumed, second.consumed = 3.0, 5.0
    health.sample(1)
    assert health.cpu == 1.6 and health.state() == "busy" and health.age == 130
    now[0] += 5
    health.sample(1)
    assert health.state() == "idle"
    now[0] += 5
    root.children_list[-1] = Process(3, now[0])  # PID reuse
    health.sample(1)
    assert health.state() == "unknown"
