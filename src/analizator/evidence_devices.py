"""Conservative Linux device policy for evidence acquisition."""

import os
import re
import stat
import struct
import sys
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path

from analizator.acquire import source_geometry


@dataclass(frozen=True)
class Device:
    name: str
    disk: str
    serial: str
    model: str
    usb: bool
    sequence: int
    partition: bool
    start: int
    size: int
    sector: int
    readonly: bool


def _value(path: Path) -> str:
    try:
        return path.read_text().strip()
    except FileNotFoundError:
        return ""


def _node(dev: int) -> Path:
    return Path(f"/sys/dev/block/{os.major(dev)}:{os.minor(dev)}").resolve(strict=True)


def inspect_device(dev: int, *, offline: bool) -> Device:
    node = _node(dev)
    part = (node / "partition").exists()
    disk = node.parent if part else node
    if "virtual" in disk.parts or not re.fullmatch(r"sd[a-z]+|nvme\d+n\d+|mmcblk\d+", disk.name):
        raise ValueError(f"{disk.name}: unsupported physical topology")
    usb = next(
        (p for p in disk.parents if (p / "idVendor").exists() and (p / "idProduct").exists()), None
    )
    serial = (
        _value(disk / "device/serial")
        or _value(disk / "wwid")
        or _value(disk / "device/wwid")
        or (_value(usb / "serial") if usb else "")
    )
    if not serial:
        raise ValueError(f"{disk.name}: missing hardware identifier")
    if offline:
        mounted = {
            line.split()[2]
            for line in Path("/proc/self/mountinfo").read_text(errors="replace").splitlines()
        }
        parts = [p for p in disk.iterdir() if (p / "partition").exists()]
        for p in [disk, *parts]:
            if (p / "dev").read_text().strip() in mounted or any((p / "holders").iterdir()):
                raise ValueError(f"{p.name}: mounted or in use")
        if part:
            start = int((node / "start").read_text())
            end = start + int((node / "size").read_text())
            if start <= 0 or end > int((disk / "size").read_text()):
                raise ValueError("invalid partition extent")
            for p in parts:
                offset = int((p / "start").read_text())
                if p != node and offset < end and start < offset + int((p / "size").read_text()):
                    raise ValueError("overlapping partitions")
    return Device(
        node.name,
        disk.name,
        serial,
        _value(disk / "device/model"),
        usb is not None,
        int((disk / "diskseq").read_text()),
        part,
        int((node / "start").read_text()) * 512 if part else 0,
        int((node / "size").read_text()) * 512,
        int((disk / "queue/logical_block_size").read_text()),
        bool(int((node / "ro").read_text()) or int((disk / "ro").read_text())),
    )


def describe(path: str) -> Device:
    st = os.stat(path, follow_symlinks=False)
    if not stat.S_ISBLK(st.st_mode):
        raise ValueError("expected a direct block device path")
    return inspect_device(st.st_rdev, offline=True)


def claim(stack: ExitStack, device: Device, *, write: bool) -> int:
    import fcntl

    fd = os.open(
        "/dev/" + device.name, os.O_EXCL | os.O_NOFOLLOW | (os.O_RDWR if write else os.O_RDONLY)
    )
    stack.callback(os.close, fd)
    st = os.fstat(fd)
    if not stat.S_ISBLK(st.st_mode) or inspect_device(st.st_rdev, offline=True) != device:
        raise ValueError("device changed after planning")
    # BLKGETDISKSEQ binds the open handle to this attachment, including after hotplug.
    (seq,) = struct.unpack("Q", fcntl.ioctl(fd, 0x80081280, bytes(8)))
    (ro,) = struct.unpack("i", fcntl.ioctl(fd, 0x125E, bytes(4)))
    if (
        seq != device.sequence
        or bool(ro) == write
        or source_geometry(fd) != (device.size, device.sector, True)
    ):
        raise ValueError("device identity, geometry or write protection changed")
    return fd


@contextmanager
def storage(directory: str, *, external: bool):
    if sys.platform != "linux":
        raise ValueError("this acquisition mode requires Linux")
    fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        dev = os.fstat(fd).st_dev
        disk = inspect_device(dev, offline=False)
        if external and not disk.usb:
            raise ValueError("RAM acquisition requires a separate USB drive")
        mounts = Path("/proc/self/mountinfo").read_text(errors="replace").splitlines()
        key = f"{os.major(dev)}:{os.minor(dev)}"
        types = {m.split(" - ")[1].split()[0] for m in mounts if m.split()[2] == key}
        if disk.readonly or not types or not types <= {"ext4", "xfs"}:
            raise ValueError("use writable direct ext4 or XFS storage")
        if external:
            for path in ("/", "/boot", "/usr", "/var", "/home"):
                if os.path.exists(path) and _node(os.stat(path).st_dev).is_relative_to(
                    _node(dev).parent if disk.partition else _node(dev)
                ):
                    raise ValueError("USB storage must be separate from system volumes")
        yield Path(f"/proc/self/fd/{fd}"), disk
    finally:
        os.close(fd)
