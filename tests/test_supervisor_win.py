"""Unit tests for the Windows AppContainer spawn helper (T-012e3, step 5).

These tests run on any platform: they mock the Win32-specific `_spawn` so we can
verify the fallback path (Job Object only) without needing a real AppContainer.
Real AppContainer validation requires a Windows host (CI job windows-latest).
"""
import sys

import pytest

pytest.importorskip("msvcrt", reason="Windows-only module (T-012e3, deferred)")
from analizator.worker import supervisor_win  # noqa: E402


class _FakeLimits:
    memory_bytes = 64 * 1024 * 1024


def test_spawn_windows_fallback(monkeypatch):
    if not sys.platform.startswith("win"):
        pytest.skip("Windows-only path")

    def _raise(*args, **kwargs):
        raise OSError("AppContainer unavailable")

    monkeypatch.setattr(supervisor_win, "_spawn", _raise)
    proc = supervisor_win.spawn_windows(
        [sys.executable, "-c", "import sys; sys.exit(0)"], _FakeLimits(), {}
    )
    assert proc is not None
    proc.wait(timeout=30)
    assert proc.returncode == 0


def test_proc_interface():
    if not sys.platform.startswith("win"):
        pytest.skip("Windows-only path")
    assert hasattr(supervisor_win._Proc, "poll")
    assert hasattr(supervisor_win._Proc, "wait")
    assert hasattr(supervisor_win._Proc, "kill")
