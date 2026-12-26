"""Use the unmodified Cisco macOS package at its supported installation path."""
import hashlib
import os
import stat
import subprocess
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

VERSION = "1.5.5"
RELEASE = f"https://github.com/Cisco-Talos/clamav/releases/tag/clamav-{VERSION}"
_TEAM = "DE8Y96K9QP"
_PACKAGE = f"clamav-{VERSION}.macos.universal.pkg"
_PACKAGE_URL = f"https://github.com/Cisco-Talos/clamav/releases/download/clamav-{VERSION}/{_PACKAGE}"
_PACKAGE_SHA256 = "b69eecbfc4eba394d7ee44b07abe9d0215801c14819465876b6e5c739205fb51"
_PACKAGE_SIZE = 153_556_707
# Regular files from the vendor's macos.universal.pkg.
# Keep the original signatures, bytes and layout; don't relocate or re-sign binaries.
_FILES = {
    "bin/freshclam": "b616a4066d1fcad1e55612c3e4628dc89c0f69c65c2db65eaa01f841de75e3d2",
    "etc/certs/clamav.crt": "60200e4b4b1b1b7257bb4550487aeb142034341f3300a8526e77a3134a940e9d",
    "lib/libclamav.12.1.0.dylib": "4ce0c29a5b3f036eef8f331d715282460e8439a913923e65f9a6aca9d2e555dd",
    "lib/libclammspack.0.8.0.dylib": "b074c3e7ce15bce221bed1ab5e159b2ed135dcbda4ce6e4085a089628f7db00e",
    "lib/libfreshclam.4.0.0.dylib": "d48458b9b1d5edf8988a6b4427dabedeb4822b77e9af46f4771bcf2f7cdbfc0f",
    "lib/libclamunrar.12.1.0.dylib": "0d1b1ddd0c89392d213439302e78e60205bd8ff795fb16cdba3668316d047302",
    "lib/libclamunrar_iface.12.1.0.dylib": "aabcf7a3e85d2a1152d5e155e2a20b3adf858e0114d64f49794ed2bf3a69b019",
}
_LINKS = {
    "libclamav.dylib": "libclamav.12.dylib",
    "libclamav.12.dylib": "libclamav.12.1.0.dylib",
    "libclammspack.dylib": "libclammspack.0.dylib",
    "libclammspack.0.dylib": "libclammspack.0.8.0.dylib",
    "libfreshclam.dylib": "libfreshclam.4.dylib",
    "libfreshclam.4.dylib": "libfreshclam.4.0.0.dylib",
    "libclamunrar.dylib": "libclamunrar.12.dylib",
    "libclamunrar.12.dylib": "libclamunrar.12.1.0.dylib",
    "libclamunrar_iface.dylib": "libclamunrar_iface.12.dylib",
    "libclamunrar_iface.12.dylib": "libclamunrar_iface.12.1.0.dylib",
}


@dataclass(frozen=True)
class Runtime:
    lib: Path
    updater: Path
    certs: Path


def root() -> Path:
    return Path("/usr/local/clamav")


def print_install_hint(command: str) -> None:
    """Explain a missing updater without executing it or claiming package validity."""
    base = root()
    updater = base / "bin/freshclam"
    if updater.is_file() and os.access(updater, os.X_OK):
        return
    print(
        f"\nUWAGA: Nie znaleziono wymaganego ClamAV w {base}. Analizator dziala bez tego skanera.\n"
        f"  1. Pobierz i otworz podpisany pakiet {_PACKAGE}:\n"
        f"     {RELEASE}\n"
        f"  2. Po instalacji pakietu pobierz tylko sygnatury ClamAV: {command} rules update clamav"
    )


def _safe_metadata(path: Path, kind: int) -> bool:
    info = path.lstat()
    return info.st_uid == 0 and stat.S_IFMT(info.st_mode) == kind and not (
        kind != stat.S_IFLNK and info.st_mode & 0o022
    )


def _install_target_missing(base: Path) -> bool:
    # Do not replace an existing path, even a dangling symlink or partial install.
    try:
        base.lstat()
    except FileNotFoundError:
        pass
    else:
        return False

    for folder in reversed(base.parents):
        try:
            if not _safe_metadata(folder, stat.S_IFDIR):
                raise ValueError(f"niezaufany katalog docelowy: {folder}")
        except FileNotFoundError:
            continue
    return True


def _install_package(package: Path, base: Path) -> None:
    subprocess.run(
        ("/usr/bin/curl", "--disable", "--fail", "--location", "--proto", "=https",
         "--proto-redir", "=https", "--max-filesize", str(_PACKAGE_SIZE), "--max-time", "900",
         "--output", str(package), _PACKAGE_URL),
        check=True, timeout=910,
    )
    if package.stat().st_size != _PACKAGE_SIZE:
        raise ValueError("rozmiar pakietu ClamAV nie zgadza sie z wydaniem Cisco")
    with package.open("rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != _PACKAGE_SHA256:
            raise ValueError("suma SHA-256 pakietu ClamAV nie zgadza sie z wydaniem Cisco")
    subprocess.run(
        ("/usr/sbin/pkgutil", "--check-signature", str(package)), check=True, timeout=120,
    )
    subprocess.run(
        ("/usr/sbin/spctl", "--assess", "--type", "install", str(package)), check=True, timeout=120,
    )
    if not _install_target_missing(base):
        raise ValueError(f"katalog {base} juz istnieje; nie zostanie zastapiony")
    subprocess.run(
        ("/usr/bin/sudo", "/usr/sbin/installer", "-pkg", str(package), "-target", "/"), check=True,
    )


def offer_install() -> None:
    """Optional setup step; the rule updater itself never installs software."""
    if sys.platform != "darwin" or not sys.stdin.isatty() or os.geteuid() == 0:
        return
    base = root()
    try:
        if not _install_target_missing(base):
            return
        answer = input(
            f"Brak ClamAV w {base}. Pobrac {_PACKAGE} z Cisco Talos "
            "i po weryfikacji zainstalowac przez sudo? [t/N] "
        )
        if answer.strip().lower() not in {"t", "tak", "y", "yes"}:
            return
        with tempfile.TemporaryDirectory(prefix="analizator-clamav-") as work:
            _install_package(Path(work) / _PACKAGE, base)
        print("ClamAV: pakiet zainstalowany. Nastepny krok pobierze i zweryfikuje sygnatury.")
    except (EOFError, KeyboardInterrupt):
        print("\nClamAV: przerwano instalacje pakietu.", file=sys.stderr)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"ClamAV: nie udalo sie zainstalowac pakietu: {exc}", file=sys.stderr)


def locate(base: Path) -> Runtime:
    """Reject missing, writable, relocated or changed vendor files before use."""
    advice = f"Install the original Cisco ClamAV {VERSION} macOS package: {RELEASE}"
    try:
        for folder in (*reversed(base.parents), base, base / "bin", base / "lib", base / "etc", base / "etc/certs"):
            if not _safe_metadata(folder, stat.S_IFDIR):
                raise ValueError(f"untrusted folder: {folder}")
        for name, target in _LINKS.items():
            alias = base / "lib" / name
            if not _safe_metadata(alias, stat.S_IFLNK) or alias.readlink() != Path(target):
                raise ValueError(f"unexpected library link: {name}")
        for relative, expected in _FILES.items():
            path = base / relative
            if not _safe_metadata(path, stat.S_IFREG):
                raise ValueError(f"untrusted file: {relative}")
            with path.open("rb") as fh:
                if hashlib.file_digest(fh, "sha256").hexdigest() != expected:
                    raise ValueError(f"file does not match the vendor package: {relative}")
        if {p.name for p in (base / "etc/certs").iterdir()} != {"clamav.crt"}:
            raise ValueError("unexpected files in the CVD certificate folder")
        updater = base / "bin/freshclam"
        if not os.access(updater, os.X_OK):
            raise ValueError("freshclam is not executable")
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"{advice}. {exc}") from exc
    return Runtime(base / "lib/libclamav.12.1.0.dylib", updater, base / "etc/certs")


def _check(*cmd: str) -> str:
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=180, check=False,
                            env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"})
    if result.returncode:
        raise RuntimeError(f"ClamAV package check {cmd[0]} failed: {result.stderr[-300:]}")
    return result.stdout


def ensure(say: Callable[[str], None]) -> Runtime:
    """Validate the installed vendor binaries without downloading or installing software."""
    base = root()
    runtime = locate(base)
    # codesign reads a file unless a literal requirement starts with '='.
    requirement = f'=anchor apple generic and certificate leaf[subject.OU] = "{_TEAM}"'
    for relative in _FILES:
        if relative.endswith(".dylib") or relative == "bin/freshclam":
            _check("/usr/bin/codesign", "--verify", "--strict", "--test-requirement", requirement,
                   str(base / relative))
    # The pinned file hashes identify the release. Even --version can require
    # freshclam.conf, so execute freshclam only with the generated update config.
    say(f"clamav: using the original signed {VERSION} package at {base}")
    return runtime
