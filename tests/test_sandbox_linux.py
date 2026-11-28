import os
import subprocess
import sys
import textwrap

import pytest

from analizator.worker.sandbox_linux import LandlockError, landlock_ruleset, seccomp_filter

linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux Landlock only")
SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))


def run_code(code: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-c", textwrap.dedent(code)], capture_output=True,
                          text=True, timeout=30)


@linux_only
def test_write_inside_tmp_is_allowed_and_outside_is_denied(tmp_path):
    inside = tmp_path / "inside.txt"
    outside = tmp_path / "outside" / "evil.txt"
    outside.parent.mkdir()
    code = f"""
    import sys
    sys.path.insert(0, {SRC!r})
    from analizator.worker.sandbox_linux import landlock_ruleset
    landlock_ruleset({str(tmp_path)!r})
    open({str(inside)!r}, "w").write("ok")
    try:
        open({str(outside)!r}, "w").write("evil")
        print("OUTSIDE_OK")
    except OSError as exc:
        print("OUTSIDE_BLOCKED", type(exc).__name__)
    """
    p = run_code(code)
    assert p.returncode == 0, p.stderr
    assert "OUTSIDE_BLOCKED" in p.stdout and inside.read_text() == "ok"


@linux_only
def test_tcp_connect_is_denied(tmp_path):
    code = f"""
    import socket, sys
    sys.path.insert(0, {SRC!r})
    from analizator.worker.sandbox_linux import landlock_ruleset
    landlock_ruleset({str(tmp_path)!r})
    try:
        socket.create_connection(("127.0.0.1", 1), timeout=1)
        print("NET_OK")
    except OSError as exc:
        print("NET_BLOCKED", type(exc).__name__)
    """
    p = run_code(code)
    assert p.returncode == 0, p.stderr
    assert "NET_BLOCKED" in p.stdout


@linux_only
def test_ruleset_requires_existing_tmpdir():
    with pytest.raises(LandlockError, match="does not exist"):
        landlock_ruleset("/nonexistent/analizator-tmp")


@linux_only
def test_seccomp_is_not_implemented():
    with pytest.raises(NotImplementedError):
        seccomp_filter()
