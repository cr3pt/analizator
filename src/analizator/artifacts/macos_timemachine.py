# FILE: src/analizator/artifacts/macos_timemachine.py
"""Time Machine configuration (T-030): /Library/Preferences/com.apple.TimeMachine.plist.

- `timemachine_settings`: AutoBackup, exclusions (SkipPaths, ExcludeByPath), last configuration.
- `timemachine_destination`: one per destination (id, volume name, network URL without the
  password, encryption, sizes, snapshot count and range).
- `timemachine_backup`: one per recorded backup date (SnapshotDates), for the timeline.
APFS local snapshots themselves are listed by the filesystem layer (T-010c), not here.
"""
import datetime as dt
import re
import urllib.parse
from collections.abc import Iterator
from typing import Any

from analizator.contracts.types import Artifact

MODULE = "macos.system"
PATH = re.compile(r"^(?:/private)?/Library/Preferences/com\.apple\.TimeMachine\.plist$")
MAX_PATHS = 1000
MAX_BACKUPS = 10_000


def _ns(v: Any) -> int | None:
    if not isinstance(v, dt.datetime):
        return None
    v = v if v.tzinfo else v.replace(tzinfo=dt.UTC)  # plistlib dates are UTC
    return int(v.timestamp() * 1_000_000) * 1000


def _str(v: Any, n: int = 1000) -> str | None:
    return v[:n] if isinstance(v, str) else None


def _paths(v: Any) -> list[str]:
    return [p[:1000] for p in v[:MAX_PATHS] if isinstance(p, str)] if isinstance(v, list) else []


def redact_url(url: str | None) -> str | None:
    """Drop a password from smb://user:pass@host/share (it must not land in reports)."""
    if not url:
        return url
    try:
        u = urllib.parse.urlsplit(url)
    except ValueError:
        return "<unparseable>"
    if u.password is None:
        return url
    host = u.hostname or ""
    netloc = f"{u.username}:***@{host}" + (f":{u.port}" if u.port else "")
    return urllib.parse.urlunsplit(u._replace(netloc=netloc))


def _destination(path: str, ts: int | None, d: dict[str, Any]) -> Iterator[Artifact]:
    raw = d.get("SnapshotDates")
    dates = sorted(n for n in map(_ns, raw if isinstance(raw, list) else []) if n is not None)
    dest_id = _str(d.get("DestinationID"), 100)
    name = _str(d.get("LastKnownVolumeName"), 255)
    yield Artifact(MODULE, "timemachine_destination", path, dates[-1] if dates else ts, {
        "severity": "info", "destination_id": dest_id, "volume_name": name,
        "network_url": redact_url(_str(d.get("NetworkURL"))),
        "encryption": _str(d.get("LastKnownEncryptionState"), 100),
        "bytes_used": d.get("BytesUsed") if isinstance(d.get("BytesUsed"), int) else None,
        "bytes_available": d.get("BytesAvailable") if isinstance(d.get("BytesAvailable"), int) else None,
        "backups": len(dates), "first_backup_ns": dates[0] if dates else None,
        "last_backup_ns": dates[-1] if dates else None,
    })
    for n in dates[-MAX_BACKUPS:]:
        yield Artifact(MODULE, "timemachine_backup", path, n,
                       {"severity": "info", "destination_id": dest_id, "volume_name": name})


def timemachine(path: str, ts: int | None, root: Any) -> Iterator[Artifact]:
    if not isinstance(root, dict):
        raise ValueError("TimeMachine plist root is not a dictionary")
    auto = root.get("AutoBackup")
    yield Artifact(MODULE, "timemachine_settings", path, ts, {
        "severity": "info", "auto_backup": auto if isinstance(auto, bool) else None,
        "skip_paths": _paths(root.get("SkipPaths")), "exclude_by_path": _paths(root.get("ExcludeByPath")),
        "skip_system_files": root.get("SkipSystemFiles") if isinstance(root.get("SkipSystemFiles"), bool) else None,
        "last_configuration_ns": _ns(root.get("LastConfigurationTraceDate")),
    })
    dests = root.get("Destinations")
    for d in dests if isinstance(dests, list) else []:
        if isinstance(d, dict):
            yield from _destination(path, ts, d)
