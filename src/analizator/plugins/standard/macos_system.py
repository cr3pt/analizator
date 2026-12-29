# FILE: src/analizator/plugins/standard/macos_system.py
"""Install history and security-relevant preference plists (T-015c).

- /Library/Receipts/InstallHistory.plist: one "install_event" per entry (date, package, process).
- com.apple.loginwindow (system and per-user): LoginHook/LogoutHook (ATT&CK T1037.002, high),
  autoLoginUser (medium), last user name.
- /Library/Preferences/com.apple.alf.plist: application firewall state.
- /Library/Preferences/com.apple.TimeMachine.plist: see macos_timemachine (T-030).
"""
import datetime as dt
import plistlib
import re
from collections.abc import Iterable, Iterator
from typing import TYPE_CHECKING, Any

from analizator.artifacts.macos_timemachine import PATH as _TIMEMACHINE
from analizator.artifacts.macos_timemachine import timemachine
from analizator.contracts.types import Artifact, FileEntry

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MODULE = "macos.system"
MAX_FILE = 16 << 20
PACKAGE_BATCH = 64  # per artifact, not a coverage limit
_INSTALL = re.compile(r"^(/private)?/Library/Receipts/InstallHistory\.plist$")
_LOGINWINDOW = re.compile(r"^(/Library|/Users/[^/]+/Library|/private/var/root/Library)/Preferences/"
                          r"com\.apple\.loginwindow\.plist$")
_ALF = re.compile(r"^/Library/Preferences/com\.apple\.alf\.plist$")
ALF_STATE = {0: "off", 1: "on", 2: "block_all"}


def _s(v: Any, n: int = 500) -> str | None:
    return v[:n] if isinstance(v, str) else None


def _ns(v: Any) -> int | None:
    if not isinstance(v, dt.datetime):
        return None
    v = v if v.tzinfo else v.replace(tzinfo=dt.UTC)  # plistlib dates are UTC
    return int(v.timestamp()) * 1_000_000_000


def install_events(path: str, root: Any) -> Iterator[Artifact]:
    if not isinstance(root, list):
        raise ValueError("InstallHistory root is not an array")
    for idx, d in enumerate(root):
        if not isinstance(d, dict):
            continue
        pkgs = d.get("packageIdentifiers")
        data: dict[str, object] = {"severity": "info", "name": _s(d.get("displayName")), "version": _s(d.get("displayVersion"), 100),
                "process": _s(d.get("processName"), 200), "content_type": _s(d.get("contentType"), 100),
                "packages": [p[:300] for p in pkgs[:PACKAGE_BATCH] if isinstance(p, str)] if isinstance(pkgs, list) else []}
        stamp = _ns(d.get("date"))
        if isinstance(pkgs, list) and len(pkgs) > PACKAGE_BATCH:
            data.update(packages_continued=True, install_index=idx)
        yield Artifact(MODULE, "install_event", path, stamp, data)
        if isinstance(pkgs, list):
            for start in range(PACKAGE_BATCH, len(pkgs), PACKAGE_BATCH):
                yield Artifact(MODULE, "install_packages_batch", path, stamp, {
                    "severity": "info", "install_index": idx, "offset": start,
                    "packages": [p[:300] for p in pkgs[start:start + PACKAGE_BATCH] if isinstance(p, str)]})


def loginwindow(path: str, ts: int | None, root: Any) -> Iterator[Artifact]:
    if not isinstance(root, dict):
        raise ValueError("loginwindow root is not a dictionary")
    for key in ("LoginHook", "LogoutHook"):
        if _s(root.get(key)):
            yield Artifact(MODULE, "login_hook", path, ts,
                           {"severity": "high", "hook": key, "command": _s(root[key])}, ("T1037.002",))
    data = {k: _s(root.get(k), 200) for k in ("autoLoginUser", "lastUserName") if _s(root.get(k))}
    if data:
        sev = "medium" if "autoLoginUser" in data else "info"
        yield Artifact(MODULE, "loginwindow_settings", path, ts, {"severity": sev, **data})


def alf(path: str, ts: int | None, root: Any) -> Iterator[Artifact]:
    if not isinstance(root, dict):
        raise ValueError("alf root is not a dictionary")
    state = root.get("globalstate")
    yield Artifact(MODULE, "firewall_state", path, ts,
                   {"severity": "info", "state": ALF_STATE.get(state, str(state)[:20]) if isinstance(state, int) else str(state)[:20],
                    "stealth": root.get("stealthenabled") == 1, "logging": root.get("loggingenabled") == 1})


def _handler(path: str) -> Any:
    if _INSTALL.match(path):
        return lambda p, ts, root: install_events(p, root)
    if _LOGINWINDOW.match(path):
        return loginwindow
    if _TIMEMACHINE.match(path):
        return timemachine
    return alf if _ALF.match(path) else None


def scan_system(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str] | None = None) -> Iterator[Artifact]:
    for e in entries:
        handler = _handler(e.path)
        if handler is None or e.kind != "file" or not e.allocated or e.size == 0:
            continue
        ts = e.mtime_ns or e.btime_ns
        try:
            if e.size > MAX_FILE:
                raise OSError(f"plist larger than {MAX_FILE} bytes, skipped")
            raw = fs.read(e.path, 0, e.size)
            if len(raw) != e.size:
                raise OSError(f"incomplete plist read: {len(raw)} of {e.size} bytes")
        except OSError as exc:
            if errors is not None:
                errors.append(f"{e.path}: {exc}")
            continue
        try:
            yield from handler(e.path, ts, plistlib.loads(raw))
        except Exception as exc:  # noqa: BLE001 - hostile plist; any parser failure is a finding
            if errors is not None:
                errors.append(f"{e.path}: plist could not be fully analyzed: {str(exc)[:200]}")
            yield Artifact(MODULE, "plist_unparseable", e.path, ts, {"severity": "medium", "error": str(exc)[:200]})
