import gzip
import hashlib
import runpy
import subprocess
import tomllib
from pathlib import Path

import pytest

from analizator.vm import host

VM = Path(__file__).resolve().parents[1] / "tools/vm"


def test_lock_uses_hashes_and_requires_all_guest_packages():
    make = runpy.run_path(str(VM / "locked-guest-deps.py"))["requirements"]
    lock = tomllib.loads((VM.parents[1] / "uv.lock").read_text())
    output = make(lock)
    assert len(output.splitlines()) == 4 and all("--hash=sha256:" in line for line in output.splitlines())
    with pytest.raises(ValueError, match="incomplete"):
        make({"package": []})


@pytest.mark.parametrize("compressed", [False, True])
def test_prepare_kernel_normalizes_arm64_image(tmp_path, compressed):
    unpack = runpy.run_path(str(VM / "prepare-kernel.py"))["unpack"]
    src, dest = tmp_path / "kernel", tmp_path / "out"
    actual = b"\0" * 56 + b"ARM\x64" + b"\0" * 40
    src.write_bytes(gzip.compress(actual) if compressed else actual)
    unpack(src, dest)
    assert dest.read_bytes() == actual
    src.write_bytes(b"not an ARM kernel")
    with pytest.raises(ValueError, match="ARM64"):
        unpack(src, tmp_path / "bad")


def test_verify_rejects_mismatched_hash_unsafe_name_and_source(tmp_path):
    module = runpy.run_path(str(VM / "verify-guest.py"))
    verify = module["verify_files"]
    names = sorted(module["FILES"])
    commit = "0123456789abcdef0123456789abcdef01234567"
    for name in names:
        (tmp_path / name).write_bytes((commit if name == "source-commit" else name).encode())
    lines = [f"{hashlib.sha256((tmp_path / name).read_bytes()).hexdigest()}  {name}" for name in names]
    manifest = tmp_path / "SHA256SUMS"
    manifest.write_text("\n".join(lines))
    verify(tmp_path, commit)
    with pytest.raises(ValueError, match="source"):
        verify(tmp_path, "0" * 40)
    manifest.write_text("\n".join(lines + ["0" * 64 + "  ../outside"]))
    with pytest.raises(ValueError, match="row"):
        verify(tmp_path, commit)
    manifest.write_text("\n".join(lines))
    (tmp_path / "root.raw").write_text("different")
    with pytest.raises(ValueError, match="digest mismatch"):
        verify(tmp_path, commit)


def test_runtime_selects_only_trusted_complete_generation(tmp_path, monkeypatch):
    monkeypatch.setattr(host.sys, "platform", "darwin")
    monkeypatch.setattr(host.platform, "machine", lambda: "arm64")
    monkeypatch.setattr(host.os, "geteuid", lambda: 12345)
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    root = tmp_path / "Library/Application Support/analizator/vm-runtime"
    name = "vm-" + "0" * 24
    generation = root / name
    generation.mkdir(parents=True)
    (root / "current").write_text(name + "\n")
    with pytest.raises(ValueError, match="not installed"):
        host.runtime()
    for item in ("analizator-vm-runner", "vmlinuz", "initrd.img", "root.raw"):
        (generation / item).write_text("material")
    assert host.runtime() == generation
    (root / "current").write_text("../unexpected")
    with pytest.raises(ValueError, match="generation"):
        host.runtime()


def test_refuses_setup_on_incompatible_host():
    if host.sys.platform != "linux":
        pytest.skip("checks the explicit Linux refusal")
    result = subprocess.run(["sh", str(VM / "setup-macos.sh")], capture_output=True, timeout=5)
    assert result.returncode == 1
    assert b"Apple-silicon macOS" in result.stderr
