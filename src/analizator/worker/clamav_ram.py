"""Private volatile workspace for ClamAV scans. No evidence is passed to the volume manager."""
import ctypes
import os
import plistlib
import re
import secrets
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

HDI = "/usr/bin/hdiutil"
DISK = "/usr/sbin/diskutil"
RAM = "ram://2097152"  # 1 GiB in 512-byte sectors


def _run(*args: str) -> bytes:
    result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, check=False)
    if result.returncode:
        raise RuntimeError(f"ClamAV RAM workspace: {args[1]} failed ({result.returncode})")
    return result.stdout


def _plist(*args: str) -> dict[str, Any]:
    value = plistlib.loads(_run(*args))
    if not isinstance(value, dict):
        raise RuntimeError("ClamAV RAM workspace: invalid volume metadata")
    return value


def _is_ram(device: str) -> bool:
    for image in _plist(HDI, "info", "-plist").get("images", []):
        if image.get("image-path") == RAM and any(
                item.get("dev-entry") == device for item in image.get("system-entities", [])):
            return True
    return False


@contextmanager
def _mac_volume() -> Iterator[str]:
    # Accept only the single new, unpartitioned device returned by our own attach.
    info = _plist(HDI, "attach", "-nomount", "-plist", RAM)
    entries = info.get("system-entities", [])
    dev = entries[0].get("dev-entry", "") if len(entries) == 1 else ""
    if not re.fullmatch(r"/dev/disk[1-9][0-9]*", dev) or not _is_ram(dev):
        raise RuntimeError("ClamAV: cannot verify new RAM device")
    try:
        label = "AZ" + secrets.token_hex(8)
        _run(DISK, "eraseVolume", "HFS+", label, dev)
        state = _plist(DISK, "info", "-plist", dev)
        root = state.get("MountPoint")
        if (state.get("DeviceNode") != dev or state.get("VolumeName") != label
                or root != "/Volumes/" + label or not _is_ram(dev) or not os.path.ismount(root)):
            raise RuntimeError("ClamAV: RAM mount verification failed")
        yield root
    finally:
        if _is_ram(dev):
            _run(HDI, "detach", dev)


def _linux_root() -> str:
    root = "/dev/shm"
    buf = ctypes.create_string_buffer(512)
    if (ctypes.CDLL(None).statfs(os.fsencode(root), ctypes.byref(buf)) != 0
            or ctypes.c_long.from_buffer(buf).value != 0x01021994):
        raise RuntimeError("ClamAV requires tmpfs on /dev/shm")
    return root


@contextmanager
def workspace() -> Iterator[str]:
    if sys.platform == "darwin":
        with _mac_volume() as root:
            with open(os.path.join(root, ".metadata_never_index"), "xb"):
                pass
            with tempfile.TemporaryDirectory(dir=root, prefix="az-") as tmp:
                yield tmp
    elif sys.platform.startswith("linux"):
        with tempfile.TemporaryDirectory(dir=_linux_root(), prefix="az-") as tmp:
            if os.stat(tmp).st_dev != os.stat(_linux_root()).st_dev:
                raise RuntimeError("ClamAV: unexpected temporary volume")
            yield tmp
    else:
        raise RuntimeError("ClamAV: no verified RAM workspace on this platform")
