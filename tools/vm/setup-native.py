"""Build and activate one tested local VM generation; never copy evidence."""
import argparse
import os
import runpy
import secrets
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from contextlib import contextmanager
from pathlib import Path
from threading import Event, Thread
from time import monotonic

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO / "src"))
from analizator.vm import backend, host  # noqa: E402
from analizator.vm.protocol import SMOKE_PDF  # noqa: E402

BASE = {
    "arm64": "sha256:51cb33aca369fafe021071cb6e9d6f0ca0c5d3aa2eb26bf67cf5a21e6a6d535b",
    "amd64": "sha256:82b100fe5a2c095d1a0fa420414f8a0aff2703543f886fa20938c1b75aceeb20",
}
VM_HARDWARE = {"apple": "Apple Virtualization", "whpx": "Windows Hypervisor Platform", "kvm": "KVM"}


def docker_local(endpoint: str, kind: str, home: Path, uid: int | None) -> bool:
    if kind == "whpx":
        return endpoint in ("npipe:////./pipe/dockerDesktopLinuxEngine", "npipe:////./pipe/docker_engine")
    local = {"unix:///var/run/docker.sock"}
    if kind == "apple":
        local.update((
            f"unix://{home}/.orbstack/run/docker.sock",
            f"unix://{home}/.docker/run/docker.sock",
            f"unix://{home}/.colima/default/docker.sock",
        ))
    elif uid is not None:
        local.add(f"unix:///run/user/{uid}/docker.sock")
    return endpoint in local


def capture(*args: str) -> str:
    return subprocess.check_output(args, cwd=REPO, timeout=30, text=True, encoding="utf-8").strip()


def local_docker(kind: str) -> tuple[list[str], str]:
    if os.environ.get("DOCKER_HOST") or os.environ.get("BUILDX_BUILDER"):
        raise ValueError("VM setup requires a local Docker builder, without a remote override")
    docker = shutil.which("docker")
    if not docker:
        if kind == "apple":
            raise ValueError("brak polecenia docker; na macOS polecamy OrbStack z narzędziami Docker i Buildx")
        raise ValueError("install and start a local Docker engine with Buildx")
    context = capture(docker, "context", "show")
    endpoint = capture(docker, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}", context)
    uid = os.getuid() if os.name == "posix" else None
    home = Path.home()
    if not docker_local(endpoint, kind, home, uid):
        hint = " Na macOS polecamy OrbStack; obsługujemy też Docker Desktop i domyślną Colimę." if kind == "apple" else ""
        raise ValueError(f"Nieobsługiwany kontekst Docker {context[:80]!r}. Wybierz lokalny silnik.{hint}")
    command = [docker, "--context", context]
    orb = kind == "apple" and (context == "orbstack" or endpoint == f"unix://{home}/.orbstack/run/docker.sock")
    try:
        os_type = capture(*command, "info", "--format", "{{.OSType}}")
    except (OSError, subprocess.SubprocessError) as exc:
        if orb:
            raise ValueError("OrbStack nie odpowiada. Uruchom aplikację OrbStack lub wpisz 'orb start', "
                             "sprawdź 'docker --context orbstack info' i ponów budowę VM.") from exc
        raise ValueError(f"Silnik Docker w kontekście {context[:80]!r} nie odpowiada. Uruchom go i ponów budowę VM.") from exc
    if os_type != "linux":
        raise ValueError("the local Docker engine must build Linux containers")
    status = capture(*command, "buildx", "inspect", context)
    if not any(line.strip() == "Driver: docker" or
               line.split() == ["Driver:", "docker"] for line in status.splitlines()):
        raise ValueError("the active Buildx builder must use the local Docker driver")
    return command, context


def check_appliance(verify, folder: Path, commit: str, arch: str) -> None:
    verify(folder, commit)
    if (folder / "guest-arch").read_text(encoding="ascii").strip() != arch:
        raise ValueError("Linux appliance architecture does not match the host")


def reuse(commit: str, verify, arch: str) -> bool:
    try:
        root = host.runtime()
        check_appliance(verify, root, commit, arch)
        host.require_custom(root)
    except (OSError, ValueError):
        return False
    return True


@contextmanager
def stage(label: str, *, wait_limit: int | None = None, pulse: float = 15.0):
    """Report host-side waiting without claiming the guest is making progress."""
    started = monotonic()
    stop = Event()
    limit = f" (guest response limit: {wait_limit} s)" if wait_limit is not None else ""
    print(f"VM: {label}{limit}", flush=True)

    def report_wait() -> None:
        while not stop.wait(pulse):
            print(f"VM: {label}: still waiting ({int(monotonic() - started)} s elapsed)", flush=True)

    thread = Thread(target=report_wait, daemon=True)
    thread.start()
    state = "stopped after"
    try:
        yield
        state = "finished in"
    finally:
        stop.set()
        thread.join(timeout=1)
        print(f"VM: {label}: {state} {int(monotonic() - started)} s", flush=True)


def smoke_tests(candidate: Path, checks: dict) -> None:
    with stage("offline test 1/4: boot and verify PDF, YARA and ClamAV", wait_limit=host.TIMEOUT):
        report = host.analyse(SMOKE_PDF, host.validate_root(candidate), diagnostics=True)
        if error := checks["smoke_failure"](report):
            raise ValueError(error)
    for position, title, check in (
        (2, "archive analysis", "smoke_archive"),
        (3, "archive text preview", "smoke_text"),
        (4, "Custom rules (two VM starts)", "smoke_custom"),
    ):
        with stage(f"offline test {position}/4: {title}", wait_limit=host.TIMEOUT * (2 if position == 4 else 1)):
            checks[check](candidate)


def setup(if_needed: bool) -> None:
    kind, arch = backend.current()
    checks = runpy.run_path(str(HERE / "verify-guest.py"))
    verify = checks["verify_files"]
    commit = capture("git", "rev-parse", "HEAD")
    if if_needed and reuse(commit, verify, arch):
        print(f"VM up to date ({VM_HARDWARE[kind]}).")
        return
    if kind == "apple":
        capture("/usr/bin/xcrun", "--find", "swiftc")
    else:
        backend.qemu_binary(kind, arch)
    docker, builder = local_docker(kind)
    base = backend.base_dir(kind)
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    s = base.lstat()
    if not stat.S_ISDIR(s.st_mode) or backend.is_link(s):
        raise ValueError("VM runtime directory cannot be a link or reparse point")
    if os.name == "posix":
        if s.st_uid != os.getuid():
            raise ValueError("VM runtime directory must be owned by this user")
        base.chmod(0o700)
    if shutil.disk_usage(base).free < 12 << 30:
        raise ValueError("VM setup needs 12 GiB free for the build")
    build_id = "vm-" + secrets.token_hex(12)
    candidate = base / build_id
    activated = created = False
    try:
        with tempfile.TemporaryDirectory(prefix=".build.", dir=base) as directory:
            work = Path(directory)
            source = work / "context"
            source.mkdir()
            with (work / "context.tar").open("xb") as archive:
                subprocess.run(["git", "archive", commit, "uv.lock", "src/analizator", "tools/vm"],
                               stdout=archive, cwd=REPO, check=True, timeout=120)
            with tarfile.open(work / "context.tar") as archive:
                archive.extractall(source, filter="data")
            # No credentials, uploaded artifacts, evidence, Docker socket or parent directories in the context.
            built = work / "artifacts"
            print(f"Building Linux {arch}; installing on {VM_HARDWARE[kind]}...", flush=True)
            image = f"docker.io/library/python:3.15.3-slim-trixie@{BASE[arch]}"
            subprocess.run([*docker, "buildx", "build", "--builder", builder, "--platform", f"linux/{arch}",
                            "--target", "appliance", "--build-arg", f"SOURCE_COMMIT={commit}",
                            "--build-arg", f"BUILD_NONCE={build_id}", "--build-arg", f"GUEST_ARCH={arch}",
                            "--build-arg", f"BASE_IMAGE={image}", "--output", f"type=local,dest={built}",
                            "--file", str(source / "tools/vm/guest.Dockerfile"), str(source)],
                           check=True, cwd=work, timeout=3600)
            with stage("verify downloaded appliance files and checksums"):
                check_appliance(verify, built, commit, arch)
            if candidate.exists() or candidate.is_symlink():
                raise ValueError("unexpected existing VM generation")
            built.rename(candidate)
            created = True
            (candidate / "platform").write_text(f"{kind}/{arch}\n", encoding="ascii")
            if os.name == "posix":
                candidate.chmod(0o700)
                for name in (*checks["FILES"], "SHA256SUMS", "platform"):
                    (candidate / name).chmod(0o400)
            if kind == "apple":
                with stage("compile and sign Apple Virtualization launcher"):
                    subprocess.run([str(source / "tools/vm/build-macos.sh"), str(candidate)],
                                   check=True, timeout=180, cwd=source)
                    (candidate / "analizator-vm-runner").chmod(0o500)
            smoke_tests(candidate, checks)
            with stage("activate the verified generation"):
                pointer = work / "current"
                pointer.write_text(build_id + "\n", encoding="ascii")
                if os.name == "posix":
                    pointer.chmod(0o600)
                os.replace(pointer, base / "current")
                activated = True
        print(f"VM ready ({VM_HARDWARE[kind]}). Static PDF, YARA, ClamAV, archive static coverage, text preview and Custom rules passed.")
    finally:
        if created and not activated and candidate.is_dir() and not backend.is_link(candidate.lstat()):
            # A signal between os.replace and the boolean cannot delete the active generation.
            ref = base / "current"
            active = ""
            if ref.is_file() and not backend.is_link(ref.lstat()):
                with ref.open(encoding="ascii") as stream:
                    active = stream.read(80).strip()
            if active != build_id:
                shutil.rmtree(candidate, ignore_errors=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--if-needed", action="store_true", help="reuse a verified generation for this commit")
    args = parser.parse_args()
    try:
        setup(args.if_needed)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        raise SystemExit(f"VM not activated: {exc}") from None
