"""Private macOS ClamAV installation. Network entry point used only by rules update."""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

VERSION = "1.5.5"
TAG = f"clamav-{VERSION}"
REPO = "Cisco-Talos/clamav"
RELEASE = f"https://api.github.com/repos/{REPO}/releases/tags/{TAG}"
MAX_PACKAGE = 512 << 20


@dataclass(frozen=True)
class Runtime:
    lib: Path
    updater: Path
    certs: Path


def root() -> Path:
    # Never resolve executable code through an evidence path or a custom rules store.
    return Path.home() / "Library/Application Support/analizator/runtime" / TAG


def locate(base: Path) -> Runtime:
    error = f"ClamAV {VERSION} incomplete. Run analizator rules update clamav"
    if base.is_symlink() or not base.is_dir():
        raise RuntimeError(error)
    paths = [p for p in base.rglob("freshclam") if p.parent.name == "bin" and p.is_file()]
    if len(paths) != 1:
        raise RuntimeError(error)
    exe = paths[0]
    prefix = exe.parent.parent
    libs = [p for p in (prefix / "lib").glob("libclamav*.dylib")
            if re.fullmatch(r"libclamav(?:\.[0-9]+)*\.dylib", p.name) and p.is_file()]
    certs = [p.parent for p in base.rglob("clamav.crt") if p.is_file()]
    if not os.access(exe, os.X_OK) or not libs or len(certs) != 1:
        raise RuntimeError(error)
    lib = min(libs, key=lambda x: len(x.name))
    for item in (lib, exe, certs[0], *certs[0].iterdir()):
        if not item.resolve(strict=True).is_relative_to(base.resolve()):
            raise RuntimeError("ClamAV package link escapes private installation")
    return Runtime(lib.resolve(), exe.resolve(), certs[0].resolve())


def _download(dest: Path) -> str:
    with urllib.request.urlopen(RELEASE, timeout=60) as response:
        meta = json.loads(response.read(2 << 20))
    assets = [a for a in meta["assets"] if a["name"].endswith(".pkg") and TAG in a["name"]]
    if meta["tag_name"] != TAG or meta.get("draft") or meta.get("prerelease") or len(assets) != 1:
        raise RuntimeError("Unexpected ClamAV release metadata")
    asset = assets[0]
    digest = asset.get("digest") or ""
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest) or not 0 < asset["size"] <= MAX_PACKAGE:
        raise RuntimeError("Missing or invalid ClamAV release checksum or size")
    if not re.fullmatch(r"[a-zA-Z0-9_.-]+", asset["name"]):
        raise RuntimeError("Invalid ClamAV asset name")
    url = f"https://github.com/{REPO}/releases/download/{TAG}/{asset['name']}"
    h = hashlib.sha256()
    with urllib.request.urlopen(url, timeout=120) as stream, dest.open("xb") as out:
        while chunk := stream.read(1 << 20):
            if out.tell() + len(chunk) > asset["size"]:
                raise RuntimeError("Oversized ClamAV download")
            h.update(chunk)
            out.write(chunk)
    if dest.stat().st_size != asset["size"] or digest != "sha256:" + h.hexdigest():
        raise RuntimeError("ClamAV package checksum or size mismatch")
    return digest


def _check(*cmd: str) -> str:
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=180, check=False,
                            env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"})
    if result.returncode:
        raise RuntimeError(f"ClamAV package check {cmd[0]} failed: {result.stderr[-300:]}")
    return result.stdout


def _assemble(expanded: Path, staged: Path) -> Runtime:
    """Combine the two verified 1.5.5 component payloads, copying only runtime files."""
    def component(kind: str) -> Path:
        path = expanded / f"{TAG}.macos.universal-{kind}.pkg/Payload/usr/local/clamav"
        if not path.is_dir() or not path.resolve().is_relative_to(expanded.resolve()):
            raise RuntimeError(f"ClamAV package lacks the expected {kind} payload")
        return path.resolve()

    programs, libraries = component("programs"), component("libraries")
    for folder in ("bin", "lib", "certs"):
        (staged / folder).mkdir(parents=True, mode=0o700, exist_ok=True)

    def regular(source: Path, base: Path, dest: Path) -> None:
        if source.is_symlink() or not source.is_file() or not source.resolve().is_relative_to(base):
            raise RuntimeError(f"ClamAV package lacks a regular {source.name}")
        shutil.copy2(source, dest)

    regular(programs / "bin/freshclam", programs, staged / "bin/freshclam")
    regular(programs / "etc/certs/clamav.crt", programs, staged / "certs/clamav.crt")
    bundled = libraries / "lib"
    if not bundled.is_dir() or bundled.is_symlink() or not bundled.resolve().is_relative_to(libraries):
        raise RuntimeError("ClamAV package lacks the expected library directory")
    for source in sorted(bundled.glob("*.dylib")):
        dest = staged / "lib" / source.name
        if source.is_symlink():
            link = source.readlink()
            if link.name != str(link) or link.suffix != ".dylib" or not source.resolve().is_relative_to(bundled):
                raise RuntimeError(f"Unexpected ClamAV library link {source.name}")
            dest.symlink_to(link)
        else:
            regular(source, bundled, dest)
    return locate(staged)


def _relocate(staged: Path, runtime: Runtime) -> None:
    """Replace the vendor's system-only runpath before any private binary is loaded."""
    bins = [runtime.updater, *(p for p in (staged / "lib").glob("*.dylib") if not p.is_symlink())]
    for binary in bins:
        rpath = "@loader_path/../lib" if binary == runtime.updater else "@loader_path"
        _check("/usr/bin/install_name_tool", "-rpath", "/usr/local/clamav/lib", rpath, str(binary))
        # The change invalidates the package's original Mach-O signature. Sign only the staged copy;
        # the signed installer and its downloaded hash were checked before extraction.
        _check("/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none",
               "--preserve-metadata=identifier,entitlements,flags,runtime,launch-constraints,library-constraints",
               str(binary))
        _check("/usr/bin/codesign", "--verify", "--strict", str(binary))


def _check_dependencies(binary: Path, output: str) -> None:
    """Read dependency rows under each Mach-O architecture header, not the headers themselves."""
    header = re.compile(re.escape(str(binary)) + r"(?: \(architecture [A-Za-z0-9_]+\))?:")
    in_slice = False
    rows = 0
    for line in output.splitlines():
        if not line.strip():
            continue
        if header.fullmatch(line):
            if in_slice and not rows:
                raise RuntimeError(f"No dependency rows in ClamAV Mach-O slice: {binary.name}")
            in_slice, rows = True, 0
            continue
        dep, version, _ = line.strip().rpartition(" (compatibility version ")
        if not in_slice or not line[0].isspace() or not version or not dep:
            raise RuntimeError(f"Unexpected ClamAV dependency listing: {binary.name}")
        rows += 1
        if dep.startswith("/") and not dep.startswith(("/usr/lib/", "/System/Library/")):
            raise RuntimeError(f"ClamAV requires non-private library {dep}")
    if not in_slice or not rows:
        raise RuntimeError(f"No dependency rows for ClamAV binary: {binary.name}")


def ensure(say: Callable[[str], None]) -> Runtime:
    if sys.platform != "darwin":
        raise RuntimeError("macOS package required")
    target = root()
    if target.exists():
        return locate(target)
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    say(f"clamav: preparing private {TAG} from {REPO}")
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        package, tree = Path(tmp) / "clamav.pkg", Path(tmp) / "payload"
        digest = _download(package)
        _check("/usr/sbin/pkgutil", "--check-signature", str(package))
        _check("/usr/sbin/spctl", "--assess", "--type", "install", str(package))
        _check("/usr/sbin/pkgutil", "--expand-full", str(package), str(tree))
        staged = Path(tmp) / "runtime"
        runtime = _assemble(tree, staged)
        _relocate(staged, runtime)
        for binary in (runtime.lib, runtime.updater):
            _check_dependencies(binary, _check("/usr/bin/otool", "-arch", "all", "-L", str(binary)))
        version = _check(str(runtime.updater), "--version")
        if not re.search(r"\bClamAV " + re.escape(VERSION) + r"(?:/|\s|$)", version):
            raise RuntimeError("Unexpected freshclam version")
        script = ("import ctypes,sys; lib=ctypes.CDLL(sys.argv[1]); "
                  "lib.cl_retver.restype=ctypes.c_char_p; print(lib.cl_retver().decode())")
        if _check(sys.executable, "-I", "-c", script, str(runtime.lib)).strip() != VERSION:
            raise RuntimeError("Unexpected libclamav version")
        (staged / "source.json").write_text(json.dumps({"release": RELEASE, "digest": digest, "relocated": True}))
        staged.rename(target)
    return locate(target)
