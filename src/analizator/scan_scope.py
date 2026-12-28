"""Conservative scan hints: fixed on-volume metadata probes, never an OS verdict."""
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Final

from analizator.contracts.protocols import FileSystem
from analizator.plugins.registry import ALL_PLATFORMS, BY_NAME

WINDOWS: Final = "windows"
MACOS: Final = "macos"
LINUX: Final = "linux"
UNKNOWN: Final = "unknown"
MIXED: Final = "mixed"
PLATFORMS = frozenset({WINDOWS, MACOS, LINUX, UNKNOWN, MIXED})

_KNOWN_FS = frozenset({"ntfs", "apfs", "hfs", "ext", "ext2", "ext3", "ext4", "fat", "fat12", "fat16", "fat32",
                       "exfat", "ufs", "btrfs", "xfs", "iso9660"})


@dataclass(frozen=True)
class Scope:
    platform: str = UNKNOWN
    fs_type: str = UNKNOWN


def detect(fs: FileSystem) -> str:
    """Check only allocated metadata at fixed paths; no reads of file contents or full walk."""
    def present(path: str, *kinds: str) -> bool:
        try:
            entry = fs.stat(path)
        except (AttributeError, OSError, ValueError, KeyError):
            return False
        return entry.allocated and entry.kind in kinds

    matches = []
    if (present("/Windows/System32/config/SYSTEM", "file")
            and present("/Windows/System32/config/SOFTWARE", "file")):
        matches.append(WINDOWS)
    if (present("/System/Library/CoreServices/SystemVersion.plist", "file")
            or (fs.fs_type in ("apfs", "hfs") and present("/private/var/db/dslocal/nodes/Default", "dir")
                and present("/Library/Preferences/com.apple.loginwindow.plist", "file"))):
        matches.append(MACOS)
    if ((present("/etc/os-release", "file", "symlink") or present("/usr/lib/os-release", "file"))
            and present("/etc/passwd", "file")):
        matches.append(LINUX)
    if getattr(fs, "errors", None):
        return UNKNOWN
    return matches[0] if len(matches) == 1 else MIXED if matches else UNKNOWN


def mismatches(scope: Scope, selected: Iterable[str]) -> list[tuple[str, str]]:
    """One reason per selected stage, no filesystem-to-OS guess or mixed-system exclusions."""
    found: list[tuple[str, str]] = []
    for name in selected:
        spec = BY_NAME.get(name)
        if spec is None:
            continue
        if spec.filesystem and scope.fs_type in _KNOWN_FS and scope.fs_type != spec.filesystem:
            found.append((name, spec.filesystem))
        elif scope.platform in ALL_PLATFORMS and scope.platform not in spec.platforms:
            reason = spec.platforms[0] if len(spec.platforms) == 1 else spec.group
            found.append((name, reason))
    return found


GROUP_LABELS = {
    "common": "General analysis",
    "windows": "Windows",
    "macos": "Apple (macOS)",
    "linux": "Linux",
    "unix": "Shared by Linux and macOS",
    "filesystems": "File system metadata",
    "apps": "Applications",
    "servers": "SERVERS",
}


def detector_group(name: str) -> str:
    """Group each scheduled stage once; platform eligibility is a separate concern."""
    name = name.removesuffix("_unrecognized").removesuffix("_recognized")
    spec = BY_NAME.get(name)
    return spec.group if spec is not None else "common"


def outside_profile(scope: Scope | None, names: Iterable[str]) -> frozenset[str]:
    return frozenset(name for name, _ in mismatches(scope, names)) if scope else frozenset()
