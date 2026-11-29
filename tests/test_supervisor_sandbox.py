import sys

import pytest

from analizator.worker.limits import Limits
from analizator.worker.supervisor import run_worker


@pytest.mark.skipif(sys.platform == "win32", reason="supervisor not implemented on Windows")
def test_sandbox_error_status():
    limits = Limits()
    result = run_worker("tests.fixtures.sandbox_fail", limits, lambda req: b"")
    assert result.status == "sandbox"
    assert result.returncode == 3
    assert "sandbox error" in result.stderr_tail
