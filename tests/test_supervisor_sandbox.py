# FILE: tests/test_supervisor_sandbox.py
import os
import subprocess
import sys

import pytest

from analizator.worker.limits import Limits
from analizator.worker.supervisor import run_worker

SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux sandbox")


@linux_only
def test_bootstrap_without_worker_tmp_is_a_hard_sandbox_error():
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": SRC}
    proc = subprocess.run(
        [sys.executable, "-P", "-m", "analizator.worker.bootstrap", Limits().to_json(), "json"],
        env=env, capture_output=True, timeout=30, check=False,
    )
    assert proc.returncode == 3
    assert b"sandbox error" in proc.stderr and b"ANALIZATOR_WORKER_TMP" in proc.stderr


@linux_only
def test_missing_module_after_sandbox_is_a_crash_not_a_sandbox_error():
    res = run_worker("no_such_module_xyz", Limits(wall_seconds=20.0), lambda r: b"",
                     extra_pythonpath=[SRC])
    assert res.status == "crashed"
    assert "ModuleNotFoundError" in res.stderr_tail
