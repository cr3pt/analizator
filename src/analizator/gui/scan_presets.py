"""Store only names, registered detector IDs and suggested platforms in scan presets."""
import json
import unicodedata
from dataclasses import dataclass

from PySide6.QtCore import QSettings

from analizator.gui import actions
from analizator.gui.i18n import tr
from analizator.gui.jobs import detector_help
from analizator.scan_scope import Scope, outside_profile

SETTINGS_KEY = "scan-presets/v1"
PLATFORMS = ("windows", "linux", "macos")
MAX_PRESETS = 64
MAX_NAME = 80
_MAX_STORED = 128 * 1024


@dataclass(frozen=True)
class ScanPreset:
    name: str
    detectors: tuple[str, ...]
    platforms: tuple[str, ...] = ()


@dataclass(frozen=True)
class BuiltinScanPreset(ScanPreset):
    """Runtime-only selection, labelled separately from user records."""


# Common Windows server evidence: file signatures, incident impact, event logs,
# application execution traces and NTFS metadata where applicable.
_WINDOWS_SERVER = ("signatures", "ransomware", "evtx", "winactivity", "mft", "usnjrnl", "logfile", "ntfsindex")
_LINUX_SERVER = ("signatures", "ransomware", "journal", "authlog", "syslog", "logins", "shellhistory", "cron")

_BUILTINS = (
    BuiltinScanPreset("Windows DFIR", (
        "signatures", "ransomware", "winactivity", "evtx", "mft", "usnjrnl", "logfile",
        "ntfsindex", "recyclebin", "minidump", "browsers", "webstorage",
    ), ("windows",)),
    BuiltinScanPreset("macOS DFIR", (
        "signatures", "ransomware", "launchd", "quarantine", "tcc", "macho", "profiles",
        "btm", "system", "fsevents", "unifiedlog", "apfsmeta", "trash", "browsers", "authlog",
    ), ("macos",)),
    BuiltinScanPreset("Linux DFIR", (
        "signatures", "ransomware", "quarantine", "journal", "authlog", "syslog", "logins",
        "shellhistory", "cron", "packages", "browsers",
    ), ("linux",)),
    BuiltinScanPreset("Windows IIS Server", (*_WINDOWS_SERVER, "iis"), ("windows",)),
    BuiltinScanPreset("Windows Exchange Server", (*_WINDOWS_SERVER, "exchange", "iis", "mail"), ("windows",)),
    # Uses event logs and host traces; there is no directory database parser.
    BuiltinScanPreset("Windows AD Server", _WINDOWS_SERVER, ("windows",)),
    BuiltinScanPreset("Linux web server", (*_LINUX_SERVER, "apache", "nginx"), ("linux",)),
    BuiltinScanPreset("Linux database server (MySQL/MariaDB)", (*_LINUX_SERVER, "mysql"), ("linux",)),
    BuiltinScanPreset("PostgreSQL server", ("signatures", "ransomware", "postgresql", "evtx", "authlog", "journal")),
    BuiltinScanPreset("Redis server", (*_LINUX_SERVER, "redis"), ("linux", "macos")),
    BuiltinScanPreset("SSH server", ("signatures", "ransomware", "ssh", "evtx", "authlog", "journal", "syslog")),
    BuiltinScanPreset("Server logs", (
        "iis", "exchange", "apache", "nginx", "mysql", "postgresql", "redis", "ssh", "evtx", "authlog", "syslog", "journal",
    )),
    BuiltinScanPreset("Quick triage scan", ("signatures", "ransomware")),
)
_SERVER_PORTABLE = frozenset({"apache", "nginx", "mysql", "postgresql", "ssh"})


def builtin_presets(scope: Scope | None = None, *, catalog_view: bool = False) -> list[BuiltinScanPreset]:
    """List read-only presets, scoped for the selected volume unless managing the catalog."""
    result = []
    for preset in _BUILTINS:
        if not catalog_view and not suitable(preset, scope):
            continue
        selected = preset.detectors
        if not catalog_view:
            outside = outside_profile(scope, selected)
            selected = tuple(name for name in selected if name not in outside)
            if preset.name == "Server logs" and (scope is None or scope.platform not in PLATFORMS):
                selected = tuple(name for name in selected if name in _SERVER_PORTABLE)
        if selected:
            result.append(BuiltinScanPreset(tr(preset.name), selected, preset.platforms))
    return result


def display_name(preset: ScanPreset) -> str:
    if isinstance(preset, BuiltinScanPreset):
        return tr("{name} (built-in)").format(name=preset.name)
    return preset.name


def validated(presets: list[ScanPreset]) -> list[ScanPreset]:
    """Return canonical selections; reject invalid data before modifying preferences."""
    if len(presets) > MAX_PRESETS:
        raise ValueError("Too many scan presets.")
    catalog = tuple(detector_help())
    known = frozenset(catalog)
    platforms = frozenset(PLATFORMS)
    out = []
    seen = set()
    for preset in presets:
        if type(preset) is not ScanPreset or not isinstance(preset.name, str):
            raise ValueError("Invalid scan preset.")
        # Control, bidi formatting and line separators have no place in GUI names.
        if any(unicodedata.category(char).startswith("C") or char in "\u2028\u2029" for char in preset.name):
            raise ValueError("Invalid scan preset name.")
        name = unicodedata.normalize("NFC", preset.name).strip()
        if not name or len(name) > MAX_NAME:
            raise ValueError("Invalid scan preset name.")
        key = name.casefold()
        if key in seen:
            raise ValueError("A scan preset already has this name.")
        seen.add(key)
        if (type(preset.detectors) is not tuple or not preset.detectors
                or len(preset.detectors) > len(known)
                or not all(type(name) is str and name in known for name in preset.detectors)):
            raise ValueError("Select known detectors for the scan preset.")
        if (type(preset.platforms) is not tuple or len(preset.platforms) > len(platforms)
                or not all(type(platform) is str and platform in platforms for platform in preset.platforms)):
            raise ValueError("Invalid scan preset platforms.")
        selected, supported = set(preset.detectors), set(preset.platforms)
        out.append(ScanPreset(name, tuple(n for n in catalog if n in selected),
                              tuple(p for p in PLATFORMS if p in supported)))
    return out


def load() -> list[ScanPreset]:
    """A malformed/stale setting is not eligible to change a scan plan silently."""
    raw = actions.settings().value(SETTINGS_KEY)
    if not isinstance(raw, str) or len(raw) > _MAX_STORED:
        return []
    try:
        records = json.loads(raw)
        if type(records) is not list or len(records) > MAX_PRESETS:
            return []
        values = []
        for record in records:
            if (type(record) is not dict or set(record) != {"name", "detectors", "platforms"}
                    or type(record["detectors"]) is not list or type(record["platforms"]) is not list):
                return []
            values.append(ScanPreset(record["name"], tuple(record["detectors"]), tuple(record["platforms"])))
        return validated(values)
    except (ValueError, RecursionError):
        return []


def save(presets: list[ScanPreset]) -> None:
    values = validated(presets)
    raw = json.dumps([{"name": p.name, "detectors": p.detectors, "platforms": p.platforms} for p in values],
                     ensure_ascii=False, separators=(",", ":"))
    if len(raw) > _MAX_STORED:
        raise ValueError("Too many scan presets.")
    prefs = actions.settings()
    prefs.setValue(SETTINGS_KEY, raw)
    prefs.sync()
    if prefs.status() != QSettings.Status.NoError:
        raise OSError("Could not save scan presets.")


def suitable(preset: ScanPreset, scope: Scope | None) -> bool:
    """Platform tags suggest where to show a preset, not where detectors may run."""
    return (not preset.platforms or scope is None or scope.platform not in PLATFORMS
            or scope.platform in preset.platforms)
