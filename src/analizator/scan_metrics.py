"""Sample the CLI and its local parser processes at most once per second."""
import time
from typing import Any


class ScanMetrics:
    def __init__(self) -> None:
        self.last = time.monotonic()
        self.served = 0
        self.cpu: dict[int, float] = {}
        self.text = ""

    def sample(self, report: dict[str, Any], eta: Any) -> None:
        now = time.monotonic()
        elapsed = now - self.last
        if elapsed < 1:
            return
        self.last = now
        fields = []
        served = report.get("served")
        if type(served) is int:
            rate = max(0, served - self.served) / elapsed / 1e6
            fields.append(f"IPC {rate:.1f} MB/s")
            self.served = served
        if eta.cur >= 0:
            skipped = eta.skipped if eta.steps[eta.cur] == "signatures" else 0
            count = max(0, eta.cur_files - skipped)
            fields.append(f"{count / max(now - eta.cur_start, .001):.0f} entries/s")
        if eta.indexed:
            fields.append("index RAM")
        try:
            import psutil
        except ImportError:
            self.text = " · ".join(fields)
            return
        try:
            parent = psutil.Process()
            rss = 0
            cpu = {}
            for proc in [parent, *parent.children(recursive=True)]:
                with proc.oneshot():
                    times = proc.cpu_times()
                    cpu[proc.pid] = times.user + times.system
                    rss += proc.memory_info().rss
            if self.cpu:
                delta = sum(max(0, value - self.cpu.get(pid, 0)) for pid, value in cpu.items())
                fields.append(f"CPU {100 * delta / elapsed:.0f}%")
            self.cpu = cpu
            fields.append(f"RSS {rss >> 20} MiB")
        except (OSError, psutil.Error):
            pass
        self.text = " · ".join(fields)
