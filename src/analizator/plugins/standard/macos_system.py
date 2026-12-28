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
MAX_EVENTS = 100_000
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
    for d in root[:MAX_EVENTS]:
        if not isinstance(d, dict):
            continue
        pkgs = d.get("packageIdentifiers")
        data: dict[str, object] = {"severity": "info", "name": _s(d.get("displayName")), "version": _s(d.get("displayVersion"), 100),
                "process": _s(d.get("processName"), 200), "content_type": _s(d.get("contentType"), 100),
                "packages": [p[:300] for p in pkgs[:64] if isinstance(p, str)] if isinstance(pkgs, list) else []}
        yield Artifact(MODULE, "install_event", path, _ns(d.get("date")), data)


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
        except OSError as exc:
            if errors is not None:
                errors.append(f"{e.path}: {exc}")
            continue
        try:
            arts = list(handler(e.path, ts, plistlib.loads(raw)))
        except Exception as exc:  # noqa: BLE001 - hostile plist; any parser failure is a finding
            yield Artifact(MODULE, "plist_unparseable", e.path, ts, {"severity": "medium", "error": str(exc)[:200]})
            continue
        yield from arts
