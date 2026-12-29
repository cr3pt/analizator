"""macOS launchd persistence: LaunchAgents/LaunchDaemons plists (ATT&CK T1543.001, T1543.004).

Plists are parsed with plistlib only (never loaded, executed or opened by launchd/Quick Look).
"""
import hashlib
import plistlib
import re
from collections.abc import Callable, Iterable, Iterator
from typing import TYPE_CHECKING, Any

from analizator.contracts.types import Artifact, FileEntry

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MAX_PLIST = 1 << 20
_SYS_RE = re.compile(r"/(System/)?Library/Launch(Agents|Daemons)/[^/]+\.plist", re.I)
_USER_RE = re.compile(r"/(Users/[^/]+|var/root)/Library/LaunchAgents/[^/]+\.plist", re.I)
_SUSP_PREFIXES = ("/tmp/", "/var/tmp/", "/users/shared/", "/volumes/", "/var/folders/", "/dev/shm/")
_INTERPRETERS = {"sh", "bash", "zsh", "dash", "ksh", "python", "python3", "perl", "ruby", "osascript", "node"}
_PAYLOAD_RE = re.compile(
    r"\b(curl|wget|nc|ncat|socat)\b|/dev/tcp|base64\s+(-d|-D|--decode)|\|\s*(ba|z)?sh\b", re.I
)
_WEAK = {"label_filename_mismatch", "target_missing", "no_program"}
_ATTACK = {"agent": "T1543.001", "daemon": "T1543.004"}


def classify_path(path: str) -> tuple[str, str] | None:
    """Return (scope, job_type) for launchd plist locations, else None."""
    p = path[len("/private") :] if path.lower().startswith("/private/") else path
    m = _SYS_RE.fullmatch(p)
    if m:
        return ("system" if m.group(1) else "global"), m.group(2)[:-1].lower()
    if _USER_RE.fullmatch(p):
        return "user", "agent"
    return None


def _strs(value: Any) -> list[str]:
    return [str(v)[:500] for v in value[:20] if isinstance(v, str)] if isinstance(value, list) else []


def _truthy(value: Any) -> bool:
    return bool(value)


def suspicious_location(program: str) -> bool:
    low = program.lower()
    low = low[len("/private") :] if low.startswith("/private/") else low
    parts = [c for c in low.split("/") if c]
    return (
        low.startswith(_SUSP_PREFIXES)
        or "/downloads/" in low
        or any(c.startswith(".") and c not in (".", "..") for c in parts[:-1])
    )


def analyze(path: str, scope: str, data: dict[str, Any], missing_target: bool) -> dict[str, Any]:
    args = _strs(data.get("ProgramArguments"))
    program = data.get("Program") if isinstance(data.get("Program"), str) else (args[0] if args else "")
    label = str(data.get("Label", ""))[:200]
    name = path.rsplit("/", 1)[-1]
    persistent = any(
        _truthy(data.get(k))
        for k in ("RunAtLoad", "KeepAlive", "StartInterval", "StartCalendarInterval",
                  "WatchPaths", "QueueDirectories")
    )
    reasons: list[str] = []
    if name.startswith("."):
        reasons.append("hidden_plist")
    if program and _PAYLOAD_RE.search(" ".join([program, *args])):
        reasons.append("payload_in_command")
    if program and suspicious_location(program):
        reasons.append("suspicious_location")
    if program and program.rsplit("/", 1)[-1] in _INTERPRETERS and any(a in ("-c", "-e") for a in args):
        reasons.append("inline_interpreter")
    if label.lower().startswith("com.apple.") and scope != "system":
        reasons.append("apple_label_outside_system")
    if label and label != name[: -len(".plist")]:
        reasons.append("label_filename_mismatch")
    if not program:
        reasons.append("no_program")
    elif missing_target:
        reasons.append("target_missing")
    strong = {"hidden_plist", "payload_in_command"} & set(reasons)
    if strong or ("suspicious_location" in reasons and persistent):
        severity = "high"
    elif set(reasons) - _WEAK:
        severity = "medium"
    else:
        severity = "info"
    return {
        "label": label, "program": str(program)[:500], "arguments": args,
        "run_at_load": _truthy(data.get("RunAtLoad")), "keep_alive": _truthy(data.get("KeepAlive")),
        "start_interval": data.get("StartInterval") if isinstance(data.get("StartInterval"), int) else None,
        "watch_paths": _strs(data.get("WatchPaths")), "user_name": str(data.get("UserName", ""))[:100],
        "disabled": data.get("Disabled") is True, "persistent": persistent,
        "reasons": reasons, "severity": severity,
    }


def _target_missing(fs: FileSystem, program: str, scope: str) -> bool:
    if scope == "system" or not program.startswith("/"):
        return False
    try:
        fs.stat(program)
    except (OSError, ValueError):
        return True
    return False


def scan_launchd(
    fs: FileSystem, entries: Iterable[FileEntry], errors: list[str] | None = None,
    include_inventory: bool = True, *, cached_sha256: Callable[[FileEntry], str | None] | None = None,
) -> Iterator[Artifact]:
    def metadata(entry: FileEntry, data: bytes, scope: str, kind: str) -> dict[str, Any]:
        digest = cached_sha256(entry) if cached_sha256 is not None else None
        return {"scope": scope, "type": kind, "sha256": digest or hashlib.sha256(data).hexdigest()}

    for e in entries:
        cls = classify_path(e.path)
        if cls is None or e.kind != "file" or not e.allocated or e.size == 0:
            continue
        scope, jtype = cls
        if e.size > MAX_PLIST:
            if errors is not None:
                errors.append(f"{e.path}: plist larger than {MAX_PLIST} bytes, skipped")
            continue
        try:
            raw = fs.read(e.path, 0, e.size)
            if len(raw) != e.size:
                raise OSError("incomplete launchd plist read")
        except OSError as exc:
            if errors is not None:
                errors.append(f"{e.path}: {exc}")
            continue
        ts = e.btime_ns or e.mtime_ns
        try:
            data = plistlib.loads(raw)
            if not isinstance(data, dict):
                raise ValueError("plist root is not a dictionary")
        except Exception as exc:  # noqa: BLE001 - hostile input, any parser failure is a finding
            yield Artifact("detect.launchd", "launchd_plist_unparseable", e.path, ts,
                           {**metadata(e, raw, scope, jtype), "severity": "medium", "error": str(exc)[:200]},
                           (_ATTACK[jtype],))
            continue
        prog = data.get("Program") if isinstance(data.get("Program"), str) else ""
        first = prog or (_strs(data.get("ProgramArguments")) or [""])[0]
        info = analyze(e.path, scope, data, _target_missing(fs, first, scope))
        flagged = info["severity"] != "info"
        if scope == "system" and not flagged or not (include_inventory or flagged):
            continue
        yield Artifact("detect.launchd", "launchd_job", e.path, ts, {**metadata(e, raw, scope, jtype), **info},
                       (_ATTACK[jtype],) if flagged else ())
