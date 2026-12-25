"""Verify the OS's attachment of a new case to a mounted macOS disk image.

Disk Utility creates and unlocks the image. Analizator never handles an image passphrase.
"""
import os
import plistlib
import stat
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from xml.parsers.expat import ExpatError

HDIUTIL = "/usr/bin/hdiutil"
VOLUMES = Path("/Volumes")


@dataclass(frozen=True, slots=True)
class VaultMount:
    root: Path
    attachment: str
    device: int
    inode: int


def _hdi_info() -> object:
    try:
        completed = subprocess.run(
            [HDIUTIL, "info", "-plist"], stdin=subprocess.DEVNULL, capture_output=True,
            check=True, timeout=8, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        )
        return plistlib.loads(completed.stdout)
    except (OSError, ValueError, subprocess.SubprocessError, plistlib.InvalidFileException, ExpatError, OverflowError):
        raise ValueError("Cannot verify the encrypted disk image with macOS.") from None


def _encrypted_attachment(payload: object, root: Path) -> str:
    """The mount point must belong to exactly one encrypted, local image attachment."""
    images = payload.get("images") if isinstance(payload, dict) else None
    if not isinstance(images, list):
        raise ValueError("Cannot verify the encrypted disk image with macOS.")
    matches = []
    for image in images:
        if not isinstance(image, dict):
            continue
        entities = image.get("system-entities")
        if isinstance(entities, list) and any(isinstance(entity, dict) and entity.get("mount-point") == str(root)
                                              for entity in entities):
            matches.append(image)
    if len(matches) != 1 or matches[0].get("image-encrypted") is not True:
        raise ValueError("Choose the mounted volume of an encrypted disk image.")
    if any("shadow" in key.lower() and value not in (None, "", "<none>", False)
           for key, value in matches[0].items() if isinstance(key, str)):
        raise ValueError("An image with a separate write overlay cannot be used for an encrypted case.")
    attachment = matches[0].get("image-path")
    if not isinstance(attachment, str) or not attachment.startswith("/") or "\x00" in attachment:
        raise ValueError("Cannot verify the encrypted disk image with macOS.")
    return attachment


def check_mount(location: str) -> VaultMount:
    """Reject missing mounts, aliases and ordinary directories (not just escaping paths)."""
    if sys.platform != "darwin" or os.geteuid() == 0:
        raise ValueError("This option requires macOS and must not run as administrator.")
    if not location.strip():
        raise ValueError("Choose the mounted volume of an encrypted disk image.")
    root = Path(location.strip()).expanduser()
    if root.parent != VOLUMES or root.is_symlink() or not root.is_mount():
        raise ValueError("Choose the mounted volume itself under /Volumes.")
    # Verify a mount rather than a leftover directory, both before and after the system query.
    first = root.stat()
    attachment = _encrypted_attachment(_hdi_info(), root)
    after = root.stat()
    if (first.st_dev, first.st_ino) != (after.st_dev, after.st_ino) or not root.is_mount() or root.is_symlink():
        raise ValueError("The encrypted volume changed. Select it again.")
    return VaultMount(root, attachment, after.st_dev, after.st_ino)


def check_output(path: str, mount: VaultMount) -> str:
    """Acquisitions made by this wizard must stay inside the selected encrypted volume."""
    target = Path(path).expanduser().resolve(strict=False)
    if target == mount.root or not target.is_relative_to(mount.root):
        raise ValueError("Choose an acquisition destination inside the encrypted volume.")
    # A nested filesystem can be a different volume even with an in-volume path.
    parent = target.parent
    while not parent.exists() and parent != mount.root:
        parent = parent.parent
    if parent.stat().st_dev != mount.device:
        raise ValueError("Choose an acquisition destination inside the encrypted volume.")
    return str(target)


@contextmanager
def prepare_new_case(path: str, mount: VaultMount) -> Iterator[tuple[int, int]]:
    """Pin the root and reserve the case by directory descriptor, never create missing parents."""
    case = Path(path)
    if case.parent != mount.root or not case.name.endswith(".noindex") or case.name == ".noindex":
        raise ValueError("The case folder must be directly inside the encrypted volume.")
    if check_mount(str(mount.root)) != mount:
        raise ValueError("The encrypted volume changed. Select it again.")
    fd = os.open(mount.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        ident = os.fstat(fd)
        if not stat.S_ISDIR(ident.st_mode) or (ident.st_dev, ident.st_ino) != (mount.device, mount.inode):
            raise ValueError("The encrypted volume changed. Select it again.")
        # Exclusive: never follow or reuse an existing name (including symlinks).
        try:
            os.mkdir(case.name, mode=0o700, dir_fd=fd)
        except FileExistsError:
            raise ValueError("This case directory already exists. Choose a new case name.") from None
        current = mount.root.stat()
        if (current.st_dev, current.st_ino) != (ident.st_dev, ident.st_ino):
            raise ValueError("The encrypted volume changed. Select it again.")
        reserved = os.stat(case.name, dir_fd=fd, follow_symlinks=False)
        if not stat.S_ISDIR(reserved.st_mode) or reserved.st_dev != mount.device:
            raise ValueError("The encrypted volume changed. Select it again.")
        yield reserved.st_dev, reserved.st_ino
    finally:
        os.close(fd)
