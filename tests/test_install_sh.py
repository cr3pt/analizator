# FILE: tests/test_install_sh.py
"""T-041a: install.sh detects the host and only plans in --dry-run (stubbed package managers)."""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "install.sh"
CORE = ("bash", "sh", "env", "uname", "cat", "grep", "sed", "tr", "id", "dirname", "head")

pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("bash") is None, reason="needs bash"
)

FEDORA = 'ID=fedora\nPRETTY_NAME="Fedora Linux 43"\n'
DEBIAN = 'ID=debian\nPRETTY_NAME="Debian GNU/Linux 13 (trixie)"\n'
ALPINE = "ID=alpine\n"


def _stub(bindir: Path, name: str, body: str) -> None:
    path = bindir / name
    path.write_text(f'#!/bin/sh\necho "{name} $*" >> "$STUB_LOG"\n{body}\n')
    path.chmod(0o755)


def _run(tmp_path: Path, stubs: dict[str, str], *args: str, os_release: str = DEBIAN,
         uname: str = "Linux", arch: str = "x86_64") -> tuple[subprocess.CompletedProcess, str]:
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    for tool in CORE:
        if tool in stubs:
            continue
        real = shutil.which(tool)
        assert real, tool
        if not (bindir / tool).exists():
            (bindir / tool).symlink_to(real)
    for name, body in stubs.items():
        _stub(bindir, name, body)
    rel = tmp_path / "os-release"
    rel.write_text(os_release)
    log = tmp_path / "stub.log"
    log.write_text("")
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    env = {"PATH": str(bindir), "HOME": str(home), "STUB_LOG": str(log),
           "AI_UNAME_S": uname, "AI_UNAME_M": arch, "AI_OS_RELEASE": str(rel),
           "AI_LSM_FILE": str(tmp_path / "no-lsm")}
    proc = subprocess.run([str(bindir / "bash"), str(SCRIPT), *args], env=env, text=True,
                          capture_output=True, stdin=subprocess.DEVNULL, start_new_session=True,
                          timeout=60, check=False)
    return proc, log.read_text()


def test_fedora_dry_run_plans_dnf_and_installs_nothing(tmp_path):
    proc, log = _run(tmp_path, {"dnf": "exit 0", "rpm": "exit 1"}, "--dry-run", os_release=FEDORA)
    assert proc.returncode == 0, proc.stderr
    out = proc.stdout
    assert "Pakiety:     dnf" in out
    assert "dnf install -y gcc gcc-c++ make" in out and "xcb-util-cursor" in out
    assert "uv z repozytorium dystrybucji (dnf)  [sudo]" in out
    assert "uv tool install --force --python 3.15 'analizator[fs,e01,apfs,yara,gui,dmg] @ " in out
    assert "--dry-run: niczego nie zmieniono." in out
    assert "dnf install" not in log  # only rpm -q queries ran
    assert "rpm -q gcc" in log


def test_debian_no_gui_with_uv_and_compiler_needs_no_system_packages(tmp_path):
    stubs = {"apt-get": "exit 0", "dpkg-query": "exit 1", "uv": "exit 0", "cc": "exit 0"}
    proc, log = _run(tmp_path, stubs, "--dry-run", "--no-gui")
    assert proc.returncode == 0, proc.stderr
    assert "Pakiety systemowe" not in proc.stdout
    assert "extras: fs,e01,apfs,yara,dmg" in proc.stdout
    assert "uv python install 3.15" in proc.stdout
    assert "Landlock:    nieznany" in proc.stdout
    assert "apt-get" not in log


def test_debian_without_uv_and_curl_plans_fetch_tools_and_astral_script(tmp_path):
    stubs = {"apt-get": "exit 0", "dpkg-query": "exit 1"}
    proc, _ = _run(tmp_path, stubs, "--dry-run", "--extras", "fs,apfs")
    assert proc.returncode == 0, proc.stderr
    assert "apt-get install -y --no-install-recommends curl ca-certificates" in proc.stdout
    assert "build-essential" not in proc.stdout  # fs/apfs have wheels for x86_64
    assert "https://astral.sh/uv/install.sh" in proc.stdout and "UV_NO_MODIFY_PATH=1" in proc.stdout


def test_lsm_file_reports_landlock(tmp_path):
    (tmp_path / "no-lsm").write_text("lockdown,capability,landlock,yama\n")
    proc, _ = _run(tmp_path, {"apt-get": "exit 0", "dpkg-query": "exit 0", "uv": ""}, "--dry-run")
    assert "Landlock:    wlaczony" in proc.stdout


def test_macos_plans_xcode_clt_and_brew_uv(tmp_path):
    stubs = {"sw_vers": "echo 27.2", "xcode-select": "exit 2", "brew": "exit 0"}
    proc, log = _run(tmp_path, stubs, "--dry-run", uname="Darwin", arch="arm64")
    assert proc.returncode == 0, proc.stderr
    out = proc.stdout
    assert "System:      Darwin arm64 (macOS 27.2)" in out
    assert "xcode-select --install" in out and "brew install uv" in out
    assert "[sudo]" not in out
    assert "brew install" not in log


def test_without_terminal_and_yes_refuses_and_changes_nothing(tmp_path):
    proc, log = _run(tmp_path, {"apt-get": "exit 0", "dpkg-query": "exit 0", "uv": "exit 0"})
    assert proc.returncode == 1
    assert "brak terminala" in proc.stderr
    assert "uv python" not in log


@pytest.mark.parametrize(("args", "os_release", "message"), [
    (("--bogus",), DEBIAN, "nieznana opcja"),
    (("--extras", "fs,nope"), DEBIAN, "nieznany extra: nope"),
    (("--uv-method", "x"), DEBIAN, "zla wartosc --uv-method"),
    (("--rules", "a;rm -rf ~"), DEBIAN, "zla wartosc --rules"),
    (("--dry-run",), ALPINE, "Alpine"),
    (("--dry-run", "--source", "/nonexistent"), DEBIAN, "brak zrodel analizatora"),
])
def test_errors(tmp_path, args, os_release, message):
    proc, _ = _run(tmp_path, {"apt-get": "exit 0"}, *args, os_release=os_release)
    assert proc.returncode != 0
    assert message in proc.stderr


def test_script_is_executable():
    assert os.access(SCRIPT, os.X_OK)


def test_rules_step_planned_and_optional(tmp_path):
    """T-042/T-047: default = everything (custom = subtracting); YARA only with the yara extra."""
    stubs = {"apt-get": "exit 0", "dpkg-query": "exit 0", "uv": "exit 0", "cc": "exit 0", "freshclam": "exit 0"}
    out = _run(tmp_path, stubs, "--dry-run")[0].stdout
    assert "Reguly i bazy do analizy: YARA Forge extended+core, SigmaHQ all+core, MITRE ATT&CK" in out
    assert "sygnatury ClamAV (~350 MB), NSRL modern+iOS (~24 GB" in out and "--without nsrl" in out
    assert '$ "$(uv tool dir --bin)/analizator" rules update || echo' in out
    out = _run(tmp_path, stubs, "--dry-run", "--extras", "fs")[0].stdout
    assert "rules update --without yara ||" in out and "YARA Forge" not in out
    assert "rules update" not in _run(tmp_path, stubs, "--dry-run", "--no-rules")[0].stdout
    out = _run(tmp_path, stubs, "--dry-run", "--rules", "yara-forge-core,nsrl-modern-minimal")[0].stdout
    assert "rules update yara-forge-core nsrl-modern-minimal ||" in out
    out = _run(tmp_path, stubs, "--dry-run", "--no-nsrl", "--without", "sigma-all", "--no-clamav")[0].stdout
    assert "rules update --without nsrl,sigma-all,clamav ||" in out and "NSRL" not in out
    assert "rules update ||" in _run(tmp_path, stubs, "--dry-run", "--all-rules")[0].stdout
    out = _run(tmp_path, stubs, "--dry-run", "--dev")[0].stdout
    assert "uv run --python 3.15 analizator rules update ||" in out
    assert _run(tmp_path, stubs, "--dry-run", "--without", "a;b")[0].returncode != 0


def test_clamav_package_planned_when_missing(tmp_path):
    """T-047: APT also updates existing ClamAV installations; skipped with --no-clamav."""
    deb = {"apt-get": "exit 0", "dpkg-query": "exit 0", "uv": "exit 0", "cc": "exit 0"}
    out = _run(tmp_path, deb, "--dry-run")[0].stdout
    assert "ClamAV (apt): clamav clamav-freshclam" in out and "apt-get install -y --no-install-recommends clamav" in out
    assert "ClamAV:      brak" in out
    out = _run(tmp_path, deb, "--dry-run", "--no-clamav")[0].stdout
    assert "ClamAV (apt)" not in out and "--without clamav" in out
    out = _run(tmp_path, deb, "--dry-run", "--no-system")[0]
    assert "ClamAV pomijam" in out.stderr and "rules update --without clamav ||" in out.stdout
    (tmp_path / "with").mkdir()
    out = _run(tmp_path / "with", {**deb, "freshclam": "exit 0"}, "--dry-run")[0].stdout
    assert "ClamAV (apt)" in out and "ClamAV:      " in out and "ClamAV:      brak" not in out
    mac = {"sw_vers": "echo 27.2", "xcode-select": "exit 0", "brew": "exit 0", "uv": "exit 0"}
    (tmp_path / "mac").mkdir()
    out = _run(tmp_path / "mac", mac, "--dry-run", uname="Darwin", arch="arm64")[0].stdout
    assert "podpisany pakiet Cisco dla macOS" in out and "brew install clamav" not in out


@pytest.mark.parametrize("present", [False, True])
def test_ubuntu_clamav_install_and_upgrade(tmp_path, present):
    ubuntu = 'ID=ubuntu\nID_LIKE=debian\nPRETTY_NAME="Ubuntu 24.04 LTS"\n'
    # Run the confirmed plan with stub executables only, including id to avoid real sudo.
    stubs = {"apt-get": "exit 0", "uv": "exit 0", "cc": "exit 0", "id": "echo 0"}
    if present:
        stubs["freshclam"] = "exit 0"
    args = ("--dev", "--no-gui", "--rules", "clamav")
    proc, log = _run(tmp_path, stubs, *args, "--yes", os_release=ubuntu)
    assert proc.returncode == 0, proc.stderr
    assert [line for line in log.splitlines() if line.startswith("apt-get ")] == [
        "apt-get update", "apt-get install -y --no-install-recommends clamav clamav-freshclam"]
    assert log.index("apt-get install") < log.index("analizator rules update clamav")
    for option in ("--no-system", "--no-clamav", "--no-rules", "--without", "--rules"):
        flags = (option, "clamav") if option == "--without" else (
            (option, "sigma-core") if option == "--rules" else (option,))
        result, _ = _run(tmp_path, stubs, "--dry-run", "--no-gui", *flags, os_release=ubuntu)
        assert result.returncode == 0 and "ClamAV (apt)" not in result.stdout


@pytest.mark.parametrize(("opts", "show"), [
    (("--rules", "clamav"), True),
    (("--no-clamav",), False),
    (("--no-rules",), False),
    (("--rules", "sigma-core"), False),
])
def test_macos_install_shows_clamav_hint_after_verification(tmp_path, opts, show):
    stubs = {"sw_vers": "echo 27.2", "xcode-select": "exit 0", "brew": "exit 0", "cc": "exit 0",
             "uv": 'case "$*" in *"print_install_hint"*) echo "CLAMAV_HINT" ;; esac'}
    proc, log = _run(tmp_path, stubs, "--dev", "--no-gui", "--yes", *opts, uname="Darwin", arch="arm64")
    assert proc.returncode == 0, proc.stderr
    assert ("print_install_hint" in log) == show
    if show:
        assert proc.stdout.index("== Dalej") < proc.stdout.index("CLAMAV_HINT")
        assert "analizator rules update clamav" in log


def test_macos_tool_install_prints_clamav_instruction_after_failed_update(tmp_path):
    tool = tmp_path / "tools"
    py_dir = tool / "analizator" / "bin"
    py_dir.mkdir(parents=True)
    bin_dir = tmp_path / "tool-bin"
    bin_dir.mkdir()
    _stub(bin_dir, "analizator", 'case "$*" in "rules update"*) exit 1 ;; esac')
    _stub(py_dir, "python", 'case "$*" in *"print_install_hint"*) echo "CLAMAV_HINT" ;; esac')
    stubs = {"sw_vers": "echo 27.2", "xcode-select": "exit 0", "brew": "exit 0", "cc": "exit 0",
             "uv": f'case "$*" in "tool dir --bin") echo "{bin_dir}" ;; "tool dir") echo "{tool}" ;; esac'}
    proc, log = _run(tmp_path, stubs, "--yes", "--no-gui", uname="Darwin", arch="arm64")
    assert proc.returncode == 0, proc.stderr
    assert "czesc regul nie zostala pobrana" in proc.stderr
    assert proc.stdout.index("== Dalej") < proc.stdout.index("CLAMAV_HINT")
    assert "analizator rules update" in log


@pytest.mark.parametrize(("options", "planned"), [
    (("--rules", "clamav"), True),
    (("--no-rules",), False),
    (("--no-system",), False),
    (("--no-clamav",), False),
    (("--yes",), False),
    (("--rules", "sigma-core"), False),
])
def test_macos_plan_keeps_optional_engine_before_signatures(tmp_path, options, planned):
    stubs = {"sw_vers": "echo 27.2", "xcode-select": "exit 0", "brew": "exit 0", "uv": "exit 0", "cc": "exit 0"}
    proc, log = _run(tmp_path, stubs, "--dry-run", *options, uname="Darwin", arch="arm64")
    assert proc.returncode == 0, proc.stderr
    assert ("offer_install" in proc.stdout) == planned
    assert "offer_install" not in log
    if planned:
        assert proc.stdout.index("offer_install") < proc.stdout.index("rules update clamav")


@pytest.mark.parametrize(("system", "arch", "expected"), [
    ("Darwin", "arm64", "VM (Apple Virtualization)"),
    ("Darwin", "x86_64", None),
    ("Linux", "x86_64", "VM (QEMU/KVM)"),
    ("Linux", "arm64", "VM (QEMU/KVM)"),
])
def test_vm_installer_platform_default_and_opt_out(tmp_path, system, arch, expected):
    stubs = {"apt-get": "exit 0", "uv": "exit 0", "sw_vers": "echo 27.2", "xcode-select": "exit 0"}
    proc, _ = _run(tmp_path, stubs, "--dry-run", "--no-rules", uname=system, arch=arch)
    assert proc.returncode == 0, proc.stderr
    if expected:
        assert expected in proc.stdout and "--if-needed" in proc.stdout
    else:
        assert "setup-native.sh" not in proc.stdout
    proc, _ = _run(tmp_path, stubs, "--dry-run", "--no-rules", "--without-vm", uname=system, arch=arch)
    assert proc.returncode == 0 and "setup-native.sh" not in proc.stdout


def test_cargo_installs_local_accelerator_in_standard_plan(tmp_path):
    proc, log = _run(tmp_path, {"cargo": "exit 1", "uv": "exit 0", "apt-get": "exit 0",
                                "dpkg-query": "exit 0", "cc": "exit 0"}, "--dry-run", "--no-rules")
    assert proc.returncode == 0, proc.stderr
    assert "--with '" + str(ROOT / "rust/evtx") + "'" in proc.stdout
    assert "cargo " not in log


def test_bundled_engine_without_cargo(tmp_path):
    dist = tmp_path / "rust/evtx/dist"
    dist.mkdir(parents=True)
    shutil.copy(ROOT / "pyproject.toml", tmp_path)
    wheel = dist / "analizator_evtx-0.17.0-cp315-cp315-linux_x86_64.whl"
    wheel.touch()
    args = ("--dry-run", "--no-rules", "--no-vm", "--source", str(tmp_path))
    stubs = {"uv": "exit 0", "apt-get": "exit 0", "dpkg-query": "exit 0", "cc": "exit 0"}
    proc, _ = _run(tmp_path, stubs, *args)
    assert proc.returncode == 0 and f"--with '{wheel}' ||" in proc.stdout
    (dist / wheel.name.replace("x86_64", "aarch64")).touch()
    proc, _ = _run(tmp_path, stubs, *args)
    assert proc.returncode == 0 and ".whl" not in proc.stdout
