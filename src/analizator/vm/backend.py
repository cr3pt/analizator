"""Platform selection for hardware-backed offline VM analysis."""
import json
import os
import platform
import stat
import sys
from pathlib import Path

KERNEL_ARGS = "root=/dev/vda rootfstype=ext4 ro quiet console=tty0 init=/usr/local/sbin/analizator-vm-init"


def select(host: str, machine: str) -> tuple[str, str] | None:
    arch = {"aarch64": "arm64", "arm64": "arm64", "amd64": "amd64", "x86_64": "amd64"}.get(machine.lower())
    if (host, arch) == ("darwin", "arm64"):
        return "apple", "arm64"
    if arch and host in ("linux", "win32"):
        return ("kvm" if host == "linux" else "whpx"), arch
    return None


def windows_edition_allowed(edition: str) -> bool:
    return edition.lower().startswith(("professional", "enterprise", "education"))


def windows_ready(arch: str) -> None:
    import ctypes
    import winreg

    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                        access=winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
        edition = winreg.QueryValueEx(key, "EditionID")[0]
    if not isinstance(edition, str) or not windows_edition_allowed(edition):
        raise ValueError("VM analysis requires Windows Pro, Enterprise or Education")
    if ctypes.windll.shell32.IsUserAnAdmin():
        raise ValueError("run VM analysis without administrator elevation")
    try:
        cap = ctypes.WinDLL("WinHvPlatform.dll", winmode=0x800).WHvGetCapability
    except (OSError, AttributeError) as exc:
        raise ValueError("enable Windows Hypervisor Platform before VM setup") from exc
    cap.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)]
    cap.restype = ctypes.c_long
    value, written = ctypes.c_uint64(), ctypes.c_uint32()
    if cap(0, ctypes.byref(value), ctypes.sizeof(value), ctypes.byref(written)) != 0 or not value.value:
        raise ValueError("Windows Hypervisor Platform is not running")
    if arch == "arm64":
        if cap(1, ctypes.byref(value), ctypes.sizeof(value), ctypes.byref(written)) != 0 or not value.value & (1 << 11):
            raise ValueError("the installed Windows Hypervisor Platform does not support ARM64")


def current() -> tuple[str, str]:
    if not (picked := select(sys.platform, platform.machine())):
        raise ValueError("VM analysis is unavailable on this system or architecture")
    if os.name == "posix" and os.geteuid() == 0:
        raise ValueError("run VM analysis as an unprivileged user")
    if sys.platform == "win32":
        if (os.environ.get("PROCESSOR_ARCHITEW6432", "").lower() == "arm64" and picked[1] != "arm64"):
            raise ValueError("use a native ARM64 Python on Windows ARM64 for VM analysis")
        windows_ready(picked[1])
    return picked


def base_dir(kind: str) -> Path:
    if kind == "apple":
        return Path.home() / "Library/Application Support/analizator/vm-runtime"
    if kind == "kvm":
        return Path.home() / ".local/share/analizator/vm-runtime"
    base = os.environ.get("LOCALAPPDATA")
    if not base or not Path(base).is_absolute() or base.startswith(("\\\\", "//")):
        raise ValueError("VM analysis requires a local Windows user profile")
    return Path(base) / "analizator" / "vm-runtime"


def qemu_binary(kind: str, arch: str) -> Path:
    tag = "aarch64" if arch == "arm64" else "x86_64"
    if kind == "kvm":
        if not Path("/dev/kvm").exists() or not os.access("/dev/kvm", os.R_OK | os.W_OK):
            raise ValueError("KVM unavailable: this account needs access to /dev/kvm")
        qemu = Path("/usr/bin") / ("qemu-system-" + tag)
    else:
        folder = os.environ.get("ProgramFiles", r"C:\Program Files")
        qemu = Path(folder) / "qemu" / ("qemu-system-" + tag + ".exe")
    if not qemu.is_file():
        raise ValueError(f"Native QEMU required: {qemu}")
    return qemu


def qemu_args(kind: str, arch: str, executable: Path, root: Path) -> list[str]:
    if kind not in ("kvm", "whpx") or arch not in ("arm64", "amd64"):
        raise ValueError("invalid native VM configuration")
    raw = {"driver": "raw", "node-name": "guestroot", "read-only": True,
           "file": {"driver": "file", "filename": str(root / "root.raw"), "read-only": True}}
    args = [
        str(executable), "-no-user-config", "-nodefaults", "-display", "none", "-monitor", "none",
        "-serial", "none", "-parallel", "none", "-nic", "none", "-no-reboot",
        "-machine", "virt" if arch == "arm64" else "q35", "-accel", kind,
        "-smp", str(max(1, min(4, os.cpu_count() or 1))), "-m", "8G",
        "-kernel", str(root / "vmlinuz"), "-initrd", str(root / "initrd.img"), "-append", KERNEL_ARGS,
        "-blockdev", json.dumps(raw, separators=(",", ":")), "-device", "virtio-blk-pci,drive=guestroot",
        "-chardev", "stdio,id=avm,signal=off", "-device", "virtio-serial-pci",
        "-device", "virtconsole,chardev=avm",
    ]
    if kind == "kvm" or arch == "arm64":
        args += ["-cpu", "host"]
    if kind == "kvm":
        args += ["-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny"]
    return args


def is_link(s: os.stat_result) -> bool:
    return stat.S_ISLNK(s.st_mode) or bool(getattr(s, "st_file_attributes", 0) & 0x400)
