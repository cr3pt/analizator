"""Read-only preflight for macOS device acquisition. Never mount or unmount a source."""
import plistlib
import re
import subprocess
from os.path import realpath
from typing import Any

_DEVICE = re.compile(r"disk[0-9]+(?:s[0-9]+)*")


def _query(*args: str) -> dict[str, Any]:
    try:
        data = subprocess.run(["/usr/sbin/diskutil", *args], capture_output=True,
                              check=True, timeout=30)
        value = plistlib.loads(data.stdout)
    except (OSError, subprocess.SubprocessError, ValueError, plistlib.InvalidFileException) as exc:
        raise ValueError(f"cannot verify macOS device state with diskutil {args[0]}") from exc
    if not isinstance(value, dict) or "Error" in value:
        raise ValueError("invalid diskutil response")
    return value


def _identifier(value: object) -> str:
    if not isinstance(value, str) or not _DEVICE.fullmatch(value):
        raise ValueError("invalid macOS disk identifier")
    return value


def _records(value: object) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise ValueError("incomplete diskutil volume information")
    return value


def _unmounted(device: str) -> dict[str, Any]:
    info = _query("info", "-plist", device)
    if info.get("DeviceIdentifier") != device or not isinstance(info.get("MountPoint"), str):
        raise ValueError(f"cannot verify mount state of {device}")
    if info["MountPoint"] or info.get("Mounted"):
        raise ValueError(f"refusing acquisition: {device} is mounted")
    return info


def check_device(source: str, size: int, sector: int) -> None:
    match = re.fullmatch(r"/dev/r?(disk[0-9]+(?:s[0-9]+)*)", realpath(source))
    if not match:
        raise ValueError("expected a macOS /dev/diskN or /dev/rdiskN device")
    device = match[1]
    info = _unmounted(device)
    if sector <= 0 or size % sector or info.get("DeviceBlockSize") != sector or info.get("Size") != size:
        raise ValueError("macOS device geometry disagrees with diskutil")
    whole = _identifier(info.get("ParentWholeDisk"))
    listing = _query("list", "-plist", whole)
    ids = listing.get("AllDisks")
    if not isinstance(ids, list) or whole not in ids or device not in ids:
        raise ValueError("cannot verify macOS disk layout")
    sources = {_identifier(name) for name in ids} if whole == device else {device}
    # APFS volumes on a physical store have different identifiers from its partitions.
    for container in _records(_query("apfs", "list", "-plist").get("Containers")):
        stores = {_identifier(s.get("DeviceIdentifier")) for s in _records(container.get("PhysicalStores"))}
        if device == container.get("ContainerReference") or sources & stores:
            sources.update(_identifier(v.get("DeviceIdentifier")) for v in _records(container.get("Volumes")))
    for name in sorted(sources - {device}):
        _unmounted(name)
