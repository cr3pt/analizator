"""Recognize a mounted ext4 volume directly on an active cryptsetup LUKS2 mapping.

The kernel mount table and sysfs describe the running system, not the evidence.
The OS administrator and mount namespace are trusted. This does not inspect the
passphrase, cipher, underlying media, or the state of a conversion in progress.
"""

import os
import re
from pathlib import Path

MOUNTINFO = Path("/proc/self/mountinfo")
SYS_BLOCK = Path("/sys/dev/block")
_MOUNT_ESCAPE = re.compile(r"\\(040|011|012|134)")
_LUKS2_UUID = re.compile(r"CRYPT-LUKS2-[0-9a-f]{32}-.+")
_REQUIRED = "Choose the root of a writable ext4 volume on an unlocked LUKS2 device."


def _unescape(field: str) -> str:
    return _MOUNT_ESCAPE.sub(lambda match: chr(int(match[1], 8)), field)


def _mount_id(mountinfo: str, root: Path, dev: str) -> str:
    """Reject ambiguous stacks, subdirectory bind mounts and indirect filesystems."""
    matches: list[list[str]] = []
    for line in mountinfo.splitlines():
        fields = line.split()
        if len(fields) >= 5 and _unescape(fields[4]) == str(root):
            matches.append(fields)
    if len(matches) != 1:
        raise ValueError(_REQUIRED)
    fields = matches[0]
    try:
        split = fields.index("-", 6)
        fs, _, super_flags = fields[split + 1:split + 4]
        if (fields[2] == dev and fields[3] == "/" and fs == "ext4" and fields[0].isascii()
                and fields[0].isdigit() and "rw" in fields[5].split(",") and "rw" in super_flags.split(",")):
            return fields[0]
    except (ValueError, IndexError):
        pass
    raise ValueError(_REQUIRED)


def attachment(root: Path, device: int) -> str:
    dev = f"{os.major(device)}:{os.minor(device)}"
    try:
        mount = _mount_id(MOUNTINFO.read_text(encoding="utf-8", errors="surrogateescape"), root, dev)
        mapper = SYS_BLOCK / dev / "dm"
        ident = (mapper / "uuid").read_text(encoding="utf-8", errors="surrogateescape").rstrip("\n")
        suspended = (mapper / "suspended").read_text(encoding="ascii").strip()
    except (OSError, UnicodeError):
        raise ValueError(_REQUIRED) from None
    if not _LUKS2_UUID.fullmatch(ident) or suspended != "0":
        raise ValueError(_REQUIRED)
    return f"linux:{mount}:{ident}"
