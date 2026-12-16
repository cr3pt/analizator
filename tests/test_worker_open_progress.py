"""Supervisor progress is opt-in, local to the opening thread, and content-free."""
import io
import os
import subprocess
import sys
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock

from analizator.ipc.frames import write_frame
from analizator.ipc.messages import Done, Hello, ReadRequest, encode
from analizator.worker.limits import Limits
from analizator.worker.open_progress import OpenProgress, current_progress
from analizator.worker.supervisor import _pump, _run, _Sinks


class ProgressTests(unittest.TestCase):
    def test_isolation_and_restore_on_error(self):
        outer, inner = OpenProgress(), OpenProgress()
        with outer.track(), ThreadPoolExecutor(max_workers=1) as pool:
            self.assertIsNone(pool.submit(current_progress).result())
            with self.assertRaises(ValueError), inner.track():
                self.assertIs(current_progress(), inner)
                raise ValueError
            self.assertIs(current_progress(), outer)
        self.assertIsNone(current_progress())

    def test_count_only_actual_valid_bytes(self):
        progress = OpenProgress()
        proc = Mock(stdout=io.BytesIO(), stdin=io.BytesIO())
        for msg in (Hello("foo", "1"), ReadRequest(1, 0, 3), ReadRequest(2, 4, 3),
                    ReadRequest(3, 5, 3), Done()):
            write_frame(proc.stdout, encode(msg))
        proc.stdout.seek(0)
        handler = Mock(side_effect=[b"ab", OSError(), b"over"])
        with progress.track():
            self.assertTrue(_pump(proc, Mock(), Limits(), _Sinks(handler))[3])
        self.assertEqual(progress.snapshot(), (3, 2))

    def test_cancel_before_launch(self):
        progress = OpenProgress()
        starter = Mock()
        progress.cancel()
        with progress.track():
            res = _run("test", Limits(), _Sinks(Mock()), (), None, ".", None, starter=starter)
        starter.assert_not_called()
        self.assertEqual(res.status, "cancelled")

    @unittest.skipUnless(os.name == "posix", "uses a separate process group")
    def test_cancel_silent_worker_from_different_thread(self):
        progress = OpenProgress()
        started = threading.Event()

        def starter(*args):
            proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(20)"],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    stdin=subprocess.PIPE, start_new_session=True)
            started.set()
            return proc

        def run():
            with progress.track():
                return _run("test", Limits(wall_seconds=5), _Sinks(Mock()), (), None,
                            ".", None, starter=starter)

        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(run)
            self.assertTrue(started.wait(3))
            progress.cancel()
            self.assertEqual(future.result(timeout=3).status, "cancelled")
