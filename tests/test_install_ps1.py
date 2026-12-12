# FILE: tests/test_install_ps1.py
"""T-041b: install.ps1 dry run (needs pwsh; on non-Windows hosts AI_FORCE_WINDOWS simulates Windows)."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "install.ps1"
PWSH = shutil.which("pwsh") or shutil.which("powershell")

pytestmark = pytest.mark.skipif(PWSH is None, reason="needs PowerShell")


def _run(*args: str, arch: str = "AMD64") -> subprocess.CompletedProcess:
    env = dict(os.environ, AI_FORCE_WINDOWS="1", AI_ARCH=arch)
    return subprocess.run([str(PWSH), "-NoProfile", "-File", str(SCRIPT), *args], env=env,
                          text=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=120,
                          check=False)


def test_dry_run_warns_and_plans_without_dmg():
    proc = _run("-DryRun", arch="ARM64")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    out = proc.stdout
    assert " arm64, PowerShell " in out
    assert "NIE jest wspierany" in out and "odmawia otwierania dowodow" in out
    assert "'analizator[fs,e01,apfs,yara,gui] @ " in out
    assert "-DryRun: niczego nie zmieniono." in out


def test_no_gui_and_unknown_extra():
    assert "extras: fs,e01,apfs,yara\n" in _run("-DryRun", "-NoGui").stdout
    proc = _run("-DryRun", "-Extras", "fs,bad")
    assert proc.returncode == 1 and "nieznany extra: bad" in proc.stdout


def test_refuses_without_terminal_or_yes():
    proc = _run()
    assert proc.returncode == 1 and "brak terminala" in proc.stdout
