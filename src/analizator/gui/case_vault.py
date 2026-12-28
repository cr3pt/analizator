"""Bind creation of a new case to an already unlocked, OS-managed encrypted volume.

Analizator never creates or unlocks the storage volume or handles its passphrase.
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
SUPPORTED = ("darwin", "linux", "win32")
_SELECT = "Choose the root of the unlocked encrypted volume."
_CHANGED = "The encrypted volume changed. Select it again."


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
    if sys.platform == "win32":
        from analizator.gui import case_vault_windows

        privileged = case_vault_windows.elevated()
    else:
        privileged = sys.platform not in SUPPORTED or os.geteuid() == 0
    if privileged:
        raise ValueError("This option requires a supported platform and must not run as administrator.")
    if not location.strip():
        raise ValueError(_SELECT)
    root = Path(location.strip()).expanduser()
    if sys.platform == "win32" and not case_vault_windows.is_drive_root(str(root)):
        raise ValueError("Choose the root of a local NTFS drive, not a mapped folder.")
    if sys.platform == "darwin" and (root.parent != VOLUMES or not root.is_mount()):
        raise ValueError("Choose the mounted volume itself under /Volumes.")
    # Verify an absolute root with no symlink aliases.
    if not root.is_absolute() or root.resolve() != root or root.is_symlink() or not root.is_dir():
        raise ValueError(_SELECT)
    first = root.stat()
    if sys.platform == "darwin":
        attachment = _encrypted_attachment(_hdi_info(), root)
    elif sys.platform == "win32":
        attachment = case_vault_windows.attachment(root)
    else:
        from analizator.gui.case_vault_linux import attachment as linux_attachment

        attachment = linux_attachment(root, first.st_dev)
    after = root.stat()
    if (first.st_dev, first.st_ino) != (after.st_dev, after.st_ino) or root.is_symlink():
        raise ValueError(_CHANGED)
    if sys.platform == "darwin" and not root.is_mount():
        raise ValueError(_CHANGED)
    return VaultMount(root, attachment, after.st_dev, after.st_ino)


def check_output(path: str, mount: VaultMount) -> str:
    """Acquisitions made by this wizard must stay inside the selected encrypted volume."""
    if sys.platform == "win32":
        raise ValueError("For a protected Windows case, add an existing image rather than acquiring a drive here.")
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
    if sys.platform == "win32":
        from analizator.gui.case_vault_windows import prepare

        with prepare(mount.root, case, mount.attachment, (mount.device, mount.inode)) as identity:
            yield identity
        return
    fd = os.open(mount.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        ident = os.fstat(fd)
        if not stat.S_ISDIR(ident.st_mode) or (ident.st_dev, ident.st_ino) != (mount.device, mount.inode):
            raise ValueError(_CHANGED)
        if check_mount(str(mount.root)) != mount:
            raise ValueError(_CHANGED)
        # Exclusive: never follow or reuse an existing name (including symlinks).
        try:
            os.mkdir(case.name, mode=0o700, dir_fd=fd)
        except FileExistsError:
            raise ValueError("This case directory already exists. Choose a new case name.") from None
        current = mount.root.stat()
        if (current.st_dev, current.st_ino) != (ident.st_dev, ident.st_ino):
            raise ValueError(_CHANGED)
        reserved = os.stat(case.name, dir_fd=fd, follow_symlinks=False)
        if not stat.S_ISDIR(reserved.st_mode) or reserved.st_dev != mount.device:
            raise ValueError(_CHANGED)
        yield reserved.st_dev, reserved.st_ino
    finally:
        os.close(fd)
