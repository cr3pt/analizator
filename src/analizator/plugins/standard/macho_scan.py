# FILE: src/analizator/plugins/standard/macho_scan.py
"""Mach-O inventory and code-signing heuristics (T-017d2; ATT&CK mapping only where it is clear).

Reads headers, load commands and the embedded signature through fs.read(); never executes or
loads a binary and never calls codesign/spctl. Signed binaries in system locations are skipped.
"""
import re
from collections.abc import Iterable, Iterator
from typing import TYPE_CHECKING, Any

from analizator.contracts.types import Artifact, FileEntry
from analizator.detect.codesign import (
    RISKY_ENTITLEMENTS,
    CodeSignature,
    SignatureError,
    parse_signature,
)
from analizator.detect.macho import MH_ALLOW_STACK_EXECUTION, MachOError, Slice, kind, parse
from analizator.plugins.standard.persistence_launchd import suspicious_location
from analizator.scan_activity import Activity, span

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MODULE = "detect.macho"
MAX_MACHO = 1 << 32
SIGNABLE = {"execute", "dylib", "bundle", "kext_bundle", "dylinker"}
_SYSTEM = ("/system/", "/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/libexec/", "/bin/", "/sbin/",
           "/library/apple/")
_BUNDLE_MAIN = re.compile(r"^(.+\.app)/Contents/MacOS/[^/]+$", re.I)
_STRONG_ENT = {"com.apple.security.cs.disable-library-validation",
               "com.apple.security.cs.allow-dyld-environment-variables"}


def bundle_ticket(fs: FileSystem, path: str) -> bool | None:
    """Stapled notarization ticket of an .app: raw ticket bytes in <app>/Contents/CodeResources.

    None when the file is not a bundle's main executable. Presence only; never verified.
    """
    m = _BUNDLE_MAIN.match(path)
    if m is None:
        return None
    try:
        head = fs.read(m.group(1) + "/Contents/CodeResources", 0, 8)
    except (OSError, ValueError, KeyError):
        return False
    return bool(head) and not head.startswith((b"<?xml", b"bplist", b"<plist"))


def system_path(path: str) -> bool:
    low = path.lower()
    low = low[len("/private") :] if low.startswith("/private/") else low
    return low.startswith(_SYSTEM)


def _signature(fs: FileSystem, path: str, s: Slice) -> CodeSignature | str:
    """Parsed signature, or the reason it is unusable: 'unsigned' or 'malformed: ...'."""
    if s.signature is None:
        return "unsigned"
    off, size = s.signature
    try:
        return parse_signature(fs.read(path, s.offset + off, size))
    except SignatureError as exc:
        return f"malformed: {exc}"


def _slice_info(fs: FileSystem, path: str, s: Slice) -> tuple[dict[str, Any], CodeSignature | str]:
    sig = _signature(fs, path, s)
    info: dict[str, Any] = {"arch": s.arch, "filetype": s.filetype, "encrypted": s.encrypted,
                            "stack_exec": bool(s.flags & MH_ALLOW_STACK_EXECUTION),
                            "dylibs": [f"{k}:{n[:300]}" for k, n in s.dylibs[:32]], "rpaths": s.rpaths[:16]}
    if isinstance(sig, str):
        info["signature"] = sig[:200]
    else:
        info.update(signature="adhoc" if "adhoc" in sig.flags else "signed", identifier=sig.identifier,
                    team_id=sig.team_id, cs_flags=sig.flags, hash_type=sig.hash_type,
                    signer_hint=sig.signer_hint, ticket=sig.ticket,
                    entitlements=sig.entitlement_keys, risky_entitlements=sig.risky_entitlements)
        if sig.entitlements_error:
            info["entitlements_error"] = sig.entitlements_error
    return info, sig


def _reasons(path: str, slices: list[dict[str, Any]]) -> list[str]:
    reasons: list[str] = []
    signable = [s for s in slices if s["filetype"] in SIGNABLE]
    states = {str(s["signature"]).split(":", 1)[0] for s in signable}
    for state in ("unsigned", "adhoc", "malformed"):
        if state in states:
            reasons.append(state if state != "malformed" else "signature_malformed")
    if any("runtime" not in s.get("cs_flags", ["runtime"]) for s in signable if s["filetype"] == "execute"):
        reasons.append("no_hardened_runtime")
    risky = {e for s in slices for e in s.get("risky_entitlements", [])}
    if risky:
        reasons.append("risky_entitlements")
    if any(s["stack_exec"] for s in slices):
        reasons.append("stack_execution")
    if any(s["encrypted"] for s in slices):
        reasons.append("encrypted")
    return reasons


def assess(path: str, reasons: list[str], risky: set[str]) -> str:
    weak_sig = {"unsigned", "adhoc", "signature_malformed"} & set(reasons)
    if weak_sig and (system_path(path) or suspicious_location(path)):
        return "high"
    if risky & _STRONG_ENT and suspicious_location(path):
        return "high"
    if {"unsigned", "signature_malformed", "risky_entitlements", "stack_execution"} & set(reasons):
        return "medium"
    return "info"


def _attack(risky: set[str]) -> tuple[str, ...]:
    return tuple(sorted({RISKY_ENTITLEMENTS[e] for e in risky} - {""}))


def analyze_file(fs: FileSystem, e: FileEntry) -> Artifact | None:
    ts = e.btime_ns or e.mtime_ns
    try:
        parsed = parse(lambda off, n: fs.read(e.path, off, n), e.size)
    except MachOError as exc:
        sev = "high" if system_path(e.path) else "medium"
        return Artifact(MODULE, "macho_malformed", e.path, ts, {"severity": sev, "error": str(exc)[:200]})
    slices = [_slice_info(fs, e.path, s)[0] for s in parsed]
    reasons = _reasons(e.path, slices)
    risky = {r for s in slices for r in s.get("risky_entitlements", [])}
    severity = assess(e.path, reasons, risky)
    main_exec = any(s["filetype"] == "execute" for s in slices)
    if severity == "info" and (system_path(e.path) or not main_exec):
        return None
    data = {"severity": severity, "reasons": reasons, "size": e.size, "slices": slices}
    ticket = bundle_ticket(fs, e.path) if main_exec else None
    if ticket is not None:
        data["bundle_ticket"] = ticket
    return Artifact(MODULE, "macho_binary", e.path, ts, data,
                    _attack(risky) if severity != "info" else ())


def scan_macho(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str] | None = None, *,
               activity: Activity | None = None) -> Iterator[Artifact]:
    for e in entries:
        if e.kind != "file" or not e.allocated or e.size < 28:
            continue
        try:
            with span(activity, "macho", e.path):
                if kind(fs.read(e.path, 0, 28)) is None:
                    continue
                if e.size > MAX_MACHO:
                    raise OSError(f"Mach-O larger than {MAX_MACHO} bytes, skipped")
                art = analyze_file(fs, e)
        except OSError as exc:
            if errors is not None:
                errors.append(f"{e.path}: {exc}")
            continue
        if art is not None:
            yield art
