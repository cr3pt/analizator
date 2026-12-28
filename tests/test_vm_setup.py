import gzip
import hashlib
import runpy
import subprocess
import tomllib
from pathlib import Path

import pytest

from analizator.vm import backend, host

VM = Path(__file__).resolve().parents[1] / "tools/vm"


def test_lock_uses_hashes_and_requires_all_guest_packages():
    make = runpy.run_path(str(VM / "locked-guest-deps.py"))["requirements"]
    lock = tomllib.loads((VM.parents[1] / "uv.lock").read_text())
    output = make(lock)
    assert len(output.splitlines()) == 5 and all("--hash=sha256:" in line for line in output.splitlines())
    assert "olefile==0.47 --hash=sha256:" in output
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
    monkeypatch.setattr(backend.platform, "machine", lambda: "arm64")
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


def test_platforms_and_locked_down_qemu_arguments(tmp_path):
    import json

    assert backend.select("darwin", "arm64") == ("apple", "arm64")
    assert backend.select("darwin", "x86_64") is None
    assert backend.select("win32", "AMD64") == ("whpx", "amd64")
    assert backend.select("linux", "aarch64") == ("kvm", "arm64")
    assert backend.windows_edition_allowed("Professional")
    assert backend.windows_edition_allowed("Education")
    assert backend.windows_edition_allowed("Enterprise")
    assert not backend.windows_edition_allowed("Core")
    for kind in ("whpx", "kvm"):
        argv = backend.qemu_args(kind, "amd64", tmp_path / "qemu", tmp_path)
        assert argv[argv.index("-accel") + 1] == kind
        assert argv[argv.index("-nic") + 1] == argv[argv.index("-monitor") + 1] == "none"
        disk = json.loads(argv[argv.index("-blockdev") + 1])
        assert disk["read-only"] and disk["file"]["read-only"]
        assert not any(token in argv for token in ("-virtfs", "-netdev", "tcg"))


def test_native_builder_refuses_remote_engine(tmp_path):
    docker_local = runpy.run_path(str(VM / "setup-native.py"))["docker_local"]
    assert docker_local("npipe:////./pipe/dockerDesktopLinuxEngine", "whpx", tmp_path, None)
    assert docker_local("unix:///run/user/1000/docker.sock", "kvm", tmp_path, 1000)
    assert not docker_local("unix:///run/user/1001/docker.sock", "kvm", tmp_path, 1000)
    assert not docker_local("ssh://host.example", "whpx", tmp_path, None)


def test_pipe_exchange_variant():
    import json

    payload = b"safe"
    child = (
        "import sys, struct\n"
        "o=sys.stdout.buffer; i=sys.stdin.buffer\n"
        "o.write(b'AVM1'); o.flush()\n"
        "tag, size = struct.unpack('>4sI', i.read(8))\n"
        "assert tag == b'SAMP' and i.read(size) == b'safe'\n"
        "o.write(struct.pack('>4sI', b'RSLT', 2) + b'{}'); o.flush()\n"
    )
    with subprocess.Popen([host.sys.executable, "-c", child], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        assert json.loads(host._pipe_exchange(proc, payload, 5)) == {}


def test_accepts_local_orbstack_and_explains_stopped_engine(monkeypatch, tmp_path):
    setup = runpy.run_path(str(VM / "setup-native.py"))
    socket = f"unix://{tmp_path}/.orbstack/run/docker.sock"
    assert setup["docker_local"](socket, "apple", tmp_path, 501)
    assert not setup["docker_local"]("ssh://orbstack.example", "apple", tmp_path, 501)
    assert not setup["docker_local"]("unix:///different/.orbstack/run/docker.sock", "apple", tmp_path, 501)
    assert not setup["docker_local"](socket, "kvm", tmp_path, 501)
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    monkeypatch.delenv("BUILDX_BUILDER", raising=False)
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr("shutil.which", lambda _: "/usr/local/bin/docker")

    def capture(*args):
        if "show" in args:
            return "orbstack"
        if "inspect" in args:
            return socket if "context" in args else "Driver: docker"
        return "linux"

    detect = setup["local_docker"]
    monkeypatch.setitem(detect.__globals__, "capture", capture)
    command, context = detect("apple")
    assert context == "orbstack" and command[-2:] == ["--context", "orbstack"]

    def stopped(*args):
        if "info" in args:
            raise subprocess.CalledProcessError(1, args)
        return capture(*args)

    monkeypatch.setitem(detect.__globals__, "capture", stopped)
    with pytest.raises(ValueError, match="orb start"):
        detect("apple")


def test_setup_shows_sandboxed_startup_failure_detail():
    smoke_failure = runpy.run_path(str(VM / "verify-guest.py"))["smoke_failure"]
    result = {"format": "pdf",
              "engines": {"static": {"status": "complete", "checked": 1, "findings": ["sample: URI: link"]},
                          "yara": {"status": "complete", "checked": 1},
                          "clamav": {"status": "failed", "checked": 0}},
              "startup_diagnostics": {"clamav": "sandbox | underlying error"}}
    message = smoke_failure(result)
    assert "clamav=failed" in message and "clamav: sandbox | underlying error" in message
    result["engines"]["clamav"] = {"status": "complete", "checked": 1}
    assert smoke_failure(result) is None


def test_setup_stage_reports_waiting_and_does_not_claim_success_on_failure(monkeypatch, capsys):
    from threading import Event

    stage = runpy.run_path(str(VM / "setup-native.py"))["stage"]
    waited = Event()
    finished = []

    def capture(message, *, flush):
        assert flush
        finished.append(message)
        if "still waiting" in message:
            waited.set()

    monkeypatch.setitem(stage.__wrapped__.__globals__, "print", capture)
    with pytest.raises(ValueError, match="bad reply"):
        with stage("offline fixture", wait_limit=260, pulse=0.01):
            assert waited.wait(3)
            raise ValueError("bad reply")
    assert finished[0] == "VM: offline fixture (guest response limit: 260 s)"
    assert any("still waiting" in line for line in finished)
    assert "stopped after" in finished[-1]
    assert not any("finished in" in line for line in finished)
    assert capsys.readouterr().out == ""


def test_setup_labels_checks_in_order_and_stops_before_later_checks(monkeypatch, tmp_path, capsys):
    smoke_tests = runpy.run_path(str(VM / "setup-native.py"))["smoke_tests"]
    monkeypatch.setattr(host, "validate_root", lambda root: root)
    monkeypatch.setattr(host, "analyse", lambda *_args, **_kw: {"validated": True})
    called = []

    def verify_pdf(report):
        assert report == {"validated": True}
        called.append("pdf")

    def fail_archive(root):
        assert root == tmp_path
        called.append("archive")
        raise ValueError("bad archive")

    with pytest.raises(ValueError, match="bad archive"):
        smoke_tests(tmp_path, {"smoke_failure": verify_pdf, "smoke_archive": fail_archive})
    assert called == ["pdf", "archive"]
    output = capsys.readouterr().out
    assert "offline test 1/4" in output and "offline test 2/4" in output
    assert "offline test 3/4" not in output and "activate" not in output
