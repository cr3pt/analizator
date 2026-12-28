"""Conservative scan hints: fixed on-volume metadata probes, never an OS verdict."""
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Final

from analizator.contracts.protocols import FileSystem

WINDOWS: Final = "windows"
MACOS: Final = "macos"
LINUX: Final = "linux"
UNKNOWN: Final = "unknown"
MIXED: Final = "mixed"
PLATFORMS = frozenset({WINDOWS, MACOS, LINUX, UNKNOWN, MIXED})

_NAMES = {
    "macos": frozenset({"launchd", "tcc", "dsstore", "macho", "profiles", "btm", "system", "fsevents",
                       "knowledgec", "biome", "unifiedlog", "messages", "notes", "keychain", "spotlight", "trash"}),
    "windows": frozenset({"recyclebin", "pagefile", "winactivity", "evtx", "minidump"}),
    "linux": frozenset({"journal", "logins"}),
    "unix": frozenset({"quarantine", "authlog", "syslog", "shellhistory", "cron", "packages"}),
    "ntfs": frozenset({"mft", "usnjrnl", "logfile", "ntfsindex"}),
    "apfs": frozenset({"apfsmeta"}),
}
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
    flags = set()
    for family in ("ntfs", "apfs"):
        if scope.fs_type in _KNOWN_FS and scope.fs_type != family:
            flags.add(family)
    if scope.platform in (WINDOWS, MACOS, LINUX):
        flags.update({WINDOWS, MACOS, LINUX} - {scope.platform})
    if scope.platform == WINDOWS:
        flags.add("unix")
    return [(name, family) for name in selected for family in _NAMES if family in flags and name in _NAMES[family]]


GROUP_LABELS = {
    "common": "General analysis",
    "windows": "Windows",
    "macos": "Apple (macOS)",
    "linux": "Linux",
    "unix": "Shared by Linux and macOS",
    "filesystems": "File system metadata",
    "apps": "Applications",
}
_APPS = frozenset({"browsers", "webstorage", "mail", "mysql"})


def detector_group(name: str) -> str:
    """Group each scheduled stage once; platform eligibility is a separate concern."""
    name = name.removesuffix("_unrecognized").removesuffix("_recognized")
    if name in _APPS:
        return "apps"
    if name in _NAMES["ntfs"] or name in _NAMES["apfs"]:
        return "filesystems"
    if name == "evtx_rules":
        return "windows"
    for family in ("windows", "macos", "linux", "unix"):
        if name in _NAMES[family]:
            return family
    return "common"


def outside_profile(scope: Scope | None, names: Iterable[str]) -> frozenset[str]:
    return frozenset(name for name, _ in mismatches(scope, names)) if scope else frozenset()
