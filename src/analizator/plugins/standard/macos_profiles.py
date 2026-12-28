# FILE: src/analizator/plugins/standard/macos_profiles.py
"""macOS configuration profiles and managed preferences (T-017d3).

Sources: *.mobileconfig / *.configprofile files (plain or CMS-signed), the installed-profile store
(/private/var/db/ConfigurationProfiles/Store/*) and /Library/Managed Preferences/**.plist.
Payloads are found by walking the plist for dictionaries with a PayloadType key, so the store's
exact layout (which changes between macOS versions) does not matter. Nothing is installed or
verified: a CMS signature is reported as present, never as valid.
"""
import plistlib
import re
from collections.abc import Iterable, Iterator
from typing import TYPE_CHECKING, Any

from analizator.contracts.types import Artifact, FileEntry

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MODULE = "macos.profiles"
MAX_FILE = 16 << 20
MAX_NODES = 20000
MAX_DEPTH = 32
MAX_PAYLOADS = 64
_PROFILE_EXT = (".mobileconfig", ".configprofile")
_STORE = re.compile(r"^(/private)?/var/db/ConfigurationProfiles/Store/[^/.][^/]*$", re.I)
# Automated Device Enrollment (DEP) markers, e.g. .cloudConfigHasActivationRecord
_DEP = re.compile(r"^(/private)?/var/db/ConfigurationProfiles/Settings/(\.cloudConfig[^/]*)$", re.I)
_MANAGED = re.compile(r"^/Library/Managed Preferences/(?:([^/]+)/)?([^/]+)\.plist$")
# PayloadType -> (severity, ATT&CK technique or "")
RISKY_PAYLOADS: dict[str, tuple[str, str]] = {
    "com.apple.mdm": ("medium", ""),
    "com.apple.security.root": ("medium", "T1553.004"),
    "com.apple.proxy.http.global": ("medium", "T1557"),
    "com.apple.dnsSettings.managed": ("medium", "T1557"),
    "com.apple.webcontent-filter": ("medium", "T1557"),
    "com.apple.vpn.managed": ("medium", ""),
    "com.apple.vpn.managed.applayer": ("medium", ""),
    "com.apple.TCC.configuration-profile-policy": ("medium", ""),
    "com.apple.syspolicy.kernel-extension-policy": ("medium", ""),
    "com.apple.system-extension-policy": ("medium", ""),
}
_DETAIL_KEYS = ("ServerURL", "CheckInURL", "Topic", "ProxyServer", "ProxyPACURL", "ServerAddresses",
                "FilterDataProviderBundleIdentifier", "RemoteAddress", "AllowedTeamIdentifiers")


class ProfileError(ValueError):
    pass


def classify(path: str) -> str | None:
    if path.lower().endswith(_PROFILE_EXT):
        return "profile"
    if _STORE.match(path):
        return "store"
    if _DEP.match(path):
        return "dep"
    if _MANAGED.match(path):
        return "managed"
    return None


def load_plist(raw: bytes) -> tuple[Any, bool]:
    """(plist root, cms_signed). A signed profile is DER CMS whose content is the XML plist."""
    signed = raw[:1] == b"\x30"
    if signed:
        start = raw.find(b"<?xml")
        start = raw.find(b"<plist") if start < 0 else start
        end = raw.find(b"</plist>", max(start, 0))
        if start < 0 or end < 0:
            raise ProfileError("CMS-signed profile without an embedded XML plist")
        raw = raw[start : end + len(b"</plist>")]
    try:
        return plistlib.loads(raw), signed
    except Exception as exc:  # noqa: BLE001 - hostile input; any parser failure is a finding
        raise ProfileError(f"plist parse error: {str(exc)[:200]}") from exc


def _short(v: Any) -> Any:
    if isinstance(v, str | int | float | bool):
        return v if not isinstance(v, str) else v[:300]
    if isinstance(v, list):
        return [_short(x) for x in v[:16] if isinstance(x, str | int | float | bool)]
    return None


def payloads(root: Any) -> list[dict[str, Any]]:
    """Every dict with a string PayloadType, depth/size bounded (hostile, possibly huge store)."""
    out: list[dict[str, Any]] = []
    stack: list[tuple[Any, int]] = [(root, 0)]
    nodes = 0
    while stack and len(out) < MAX_PAYLOADS:
        node, depth = stack.pop()
        nodes += 1
        if nodes > MAX_NODES or depth > MAX_DEPTH:
            raise ProfileError("plist too large or too deeply nested")
        if isinstance(node, dict):
            if isinstance(node.get("PayloadType"), str):
                out.append(_payload(node))
            stack.extend((v, depth + 1) for v in reversed(list(node.values())))
        elif isinstance(node, list):
            stack.extend((v, depth + 1) for v in reversed(node))
    return out


def _payload(d: dict[str, Any]) -> dict[str, Any]:
    ptype = d["PayloadType"][:200]
    info: dict[str, Any] = {"type": ptype}
    for k in ("PayloadIdentifier", "PayloadDisplayName", "PayloadOrganization", "PayloadUUID"):
        if isinstance(d.get(k), str):
            info[k[len("Payload"):].lower()] = d[k][:300]
    details = {k: _short(d[k]) for k in _DETAIL_KEYS if k in d and _short(d[k]) is not None}
    if ptype == "com.apple.TCC.configuration-profile-policy" and isinstance(d.get("Services"), dict):
        details["services"] = sorted(str(s)[:100] for s in list(d["Services"])[:64])
    if details:
        info["details"] = details
    return info


def _assess(items: list[dict[str, Any]]) -> tuple[str, tuple[str, ...]]:
    hits = [RISKY_PAYLOADS[p["type"]] for p in items if p["type"] in RISKY_PAYLOADS]
    severity = "medium" if hits else "info"
    return severity, tuple(sorted({t for _, t in hits} - {""}))


def _artifact(e: FileEntry, kind: str, raw: bytes) -> Artifact:
    ts = e.mtime_ns or e.btime_ns
    try:
        root, signed = load_plist(raw)
        items = payloads(root) if kind != "managed" else []
    except ProfileError as exc:
        return Artifact(MODULE, "profile_unparseable", e.path, ts,
                        {"source": kind, "severity": "medium", "error": str(exc)[:200]})
    if kind == "managed":
        m = _MANAGED.match(e.path)
        assert m is not None
        keys = [str(k)[:200] for k in root][:64] if isinstance(root, dict) else []
        return Artifact(MODULE, "managed_preferences", e.path, ts,
                        {"severity": "info", "user": m.group(1) or "", "domain": m.group(2), "keys": keys})
    severity, attack = _assess(items)
    data = {"source": kind, "severity": severity, "cms_signed": signed, "payloads": items}
    if len(items) >= MAX_PAYLOADS:
        data["payloads_truncated"] = True
    if isinstance(root, dict) and isinstance(root.get("PayloadIdentifier"), str):
        data["identifier"] = root["PayloadIdentifier"][:300]
    return Artifact(MODULE, "config_profile", e.path, ts, data, attack)


def scan_profiles(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str] | None = None) -> Iterator[Artifact]:
    for e in entries:
        kind = classify(e.path)
        if kind is None or e.kind != "file" or not e.allocated:
            continue
        if kind == "dep":
            yield Artifact(MODULE, "mdm_enrollment_marker", e.path, e.mtime_ns or e.btime_ns,
                           {"severity": "info", "marker": e.path.rsplit("/", 1)[-1], "size": e.size})
            continue
        if e.size == 0:
            continue
        try:
            if e.size > MAX_FILE:
                raise OSError(f"profile larger than {MAX_FILE} bytes, skipped")
            raw = fs.read(e.path, 0, e.size)
        except OSError as exc:
            if errors is not None:
                errors.append(f"{e.path}: {exc}")
            continue
        yield _artifact(e, kind, raw)
