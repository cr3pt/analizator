# FILE: tests/test_install_ps1.py
"""T-041b: install.ps1 dry run (needs pwsh; on non-Windows hosts AI_FORCE_WINDOWS simulates Windows)."""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "install.ps1"
PWSH = shutil.which("pwsh") or shutil.which("powershell")

pytestmark = pytest.mark.skipif(PWSH is None, reason="needs PowerShell")


def _run(*args: str, arch: str = "AMD64", edition: str = "") -> subprocess.CompletedProcess:
    env = dict(os.environ, AI_FORCE_WINDOWS="1", AI_ARCH=arch, AI_EDITION=edition)
    return subprocess.run([str(PWSH), "-NoProfile", "-File", str(SCRIPT), *args], env=env,
                          text=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=120,
                          check=False)


def test_dry_run_plans_without_dmg():
    proc = _run("-DryRun", arch="ARM64")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    out = proc.stdout
    assert " arm64, PowerShell " in out
    assert "NIE jest wspierany" not in out and "Wykonac plan mimo" not in out
    assert "'analizator[fs,e01,apfs,yara,gui] @ " in out
    assert "-DryRun: niczego nie zmieniono." in out


def test_no_gui_and_unknown_extra():
    assert "extras: fs,e01,apfs,yara\n" in _run("-DryRun", "-NoGui").stdout
    proc = _run("-DryRun", "-Extras", "fs,bad")
    assert proc.returncode == 1 and "nieznany extra: bad" in proc.stdout


def test_refuses_without_terminal_or_yes():
    proc = _run()
    assert proc.returncode == 1 and "brak terminala" in proc.stdout


_FAKE_UV = """#!/bin/sh
echo "uv $*" >> "$LOG"
if [ "$1 $2" = "tool dir" ]; then echo "$BINDIR"; fi
exit 0
"""

_FAKE_WINGET = """#!/bin/sh
echo "winget $*" >> "$LOG"
d="$LOCALAPPDATA/Microsoft/WinGet/Packages/astral-sh.uv_Microsoft.Winget.Source_8wekyb3d8bbwe"
mkdir -p "$d" && cp "$FAKE_UV" "$d/uv.exe" && chmod +x "$d/uv.exe"
"""


def _exe(path: Path, body: str) -> Path:
    path.write_text(body)
    path.chmod(0o755)
    return path


def test_uv_from_winget_used_without_new_shell(tmp_path):
    """winget puts uv outside the process PATH; later steps must still find and run it."""
    fake = tmp_path / "fakebin"
    fake.mkdir()
    bindir = tmp_path / "tools bin"
    bindir.mkdir()
    _exe(bindir / "analizator", "#!/bin/sh\necho \"analizator $*\" >> \"$LOG\"\necho 'analizator 9.9'\n")
    _exe(fake / "winget", _FAKE_WINGET)
    home = tmp_path / "home"
    home.mkdir()
    log = tmp_path / "log.txt"
    env = dict(os.environ, AI_FORCE_WINDOWS="1", AI_ARCH="AMD64", HOME=str(home),
               PATH=f"{fake}:{Path(PWSH).resolve().parent}:/usr/bin:/bin",
               LOCALAPPDATA=str(tmp_path / "Local App Data"), LOG=str(log), BINDIR=str(bindir),
               FAKE_UV=str(_exe(tmp_path / "uv-src", _FAKE_UV)))
    proc = subprocess.run([str(PWSH), "-NoProfile", "-File", str(SCRIPT), "-Yes", "-NoClamAV"], env=env,
                          text=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=120,
                          check=False)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    calls = log.read_text().splitlines()
    assert calls[0].startswith("winget install --id astral-sh.uv")
    assert calls[1] == "uv python install 3.15"
    assert calls[2].startswith("uv tool install --force --python 3.15 analizator[")
    assert calls[3:] == ["uv tool update-shell", "uv tool dir --bin", "analizator rules update --without clamav",
                         "uv tool dir --bin", "analizator --version"]
    assert "analizator 9.9" in proc.stdout
    assert "> uv python install 3.15" in proc.stdout  # plan shows plain 'uv'


def test_rules_step_planned_and_optional(tmp_path, monkeypatch):
    """T-047: default = everything, custom = subtracting, with an engine available."""
    if sys.platform == "win32":
        (tmp_path / "freshclam.cmd").write_text("@exit /b 0\n")
    else:
        _exe(tmp_path / "freshclam", "#!/bin/sh\nexit 0\n")
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])
    out = _run("-DryRun").stdout
    assert "Reguly i bazy do analizy: YARA Forge extended+core, SigmaHQ all+core, MITRE ATT&CK" in out
    assert "NSRL modern+iOS (~24 GB" in out and "-NoNsrl" in out
    assert "> analizator rules update\n" in out
    assert "> analizator rules update --without yara" in _run("-DryRun", "-Extras", "fs").stdout
    assert "rules update" not in _run("-DryRun", "-NoRules").stdout
    assert "> analizator rules update yara-forge-core nsrl-ios-minimal" in _run(
        "-DryRun", "-Rules", "yara-forge-core,nsrl-ios-minimal").stdout
    assert "> analizator rules update --without sigma-all,nsrl,clamav\n" in _run(
        "-DryRun", "-Without", "sigma-all", "-NoNsrl", "-NoClamAV").stdout
    assert _run("-DryRun", "-Rules", "x;rm").returncode != 0
    assert _run("-DryRun", "-Without", "x;rm").returncode != 0


def test_clamav_from_winget_when_missing(tmp_path):
    fake = tmp_path / "fakebin"
    fake.mkdir()
    _exe(fake / "winget", "#!/bin/sh\nexit 0\n")
    pwdir = str(Path(PWSH).resolve().parent)
    env = dict(os.environ, AI_FORCE_WINDOWS="1", AI_ARCH="AMD64", PATH=f"{fake}:{pwdir}")
    env.pop("ProgramFiles", None)

    def run(*args):
        return subprocess.run([str(PWSH), "-NoProfile", "-File", str(SCRIPT), "-DryRun", *args], env=env,
                              text=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=120, check=False)
    out = run().stdout
    assert "ClamAV:      brak" in out and "winget install --id Cisco.ClamAV -e" in out
    assert "Cisco.ClamAV" not in run("-NoClamAV").stdout
    (fake / "winget").unlink()
    proc = run()
    assert "brak winget: ClamAV pomijam" in proc.stdout and "rules update --without clamav" in proc.stdout


@pytest.mark.skipif(sys.platform == "win32", reason="simulated Windows editions")
@pytest.mark.parametrize("edition", ["Professional", "Education", "Enterprise", "Core"])
def test_windows_vm_edition_and_opt_out(edition):
    proc = _run("-DryRun", "-NoRules", edition=edition)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert ("Windows Hypervisor Platform" in proc.stdout) == (edition != "Core")
    opt_out = _run("-DryRun", "-NoRules", "-WithoutVm", edition=edition)
    assert opt_out.returncode == 0 and "Windows Hypervisor Platform" not in opt_out.stdout
    if edition == "Core":
        forced = _run("-DryRun", "-WithVm", edition=edition)
        assert forced.returncode == 1 and "Windows Pro" in forced.stdout
