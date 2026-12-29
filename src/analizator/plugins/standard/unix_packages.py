# FILE: src/analizator/plugins/standard/unix_packages.py
"""Software installation logs (T-057c), detector `packages`: `package_event` per action.

Linux: /var/log/dpkg.log* (install/upgrade/remove/purge), /var/log/apt/history.log* (one event per
apt run: command line, requesting user, packages), /var/log/yum.log*, /var/log/dnf.rpm.log*.
macOS: /private/var/log/install.log* (PackageKit installs, installer command, unsigned packages).
InstallHistory.plist stays with the `system` detector. Plain, rotated, .gz or .bz2.
"""
import re
import zlib
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from analizator.artifacts.unix_log_stream import lines
from analizator.contracts.types import Artifact, FileEntry
from analizator.plugins.standard.unix_auth import _MONTHS

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MODULE, MAC_MODULE = "linux.packages", "macos.packages"
KIND = "package_event"
PACKAGES_PER_PART = 200
PACKAGE_CHARS_PER_PART = 50_000
_ROT = r"(?:[.-]\d+)?(?:\.gz|\.bz2)?$"
FILES = {"dpkg": re.compile(r"^/var/log/dpkg\.log" + _ROT), "apt": re.compile(r"^/var/log/apt/history\.log" + _ROT),
         "yum": re.compile(r"^/var/log/yum\.log" + _ROT), "dnf": re.compile(r"^/var/log/dnf\.rpm\.log" + _ROT),
         "macos": re.compile(r"^(?:/private)?/var/log/install\.log" + _ROT)}
_DPKG = re.compile(r"^(?P<ts>\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) (?P<action>install|upgrade|remove|purge) "
                   r"(?P<pkg>\S+) (?P<old>\S+) (?P<new>\S+)")
_YUM = re.compile(r"^(?P<mon>[A-Z][a-z]{2}) +(?P<day>\d{1,2}) (?P<hms>\d\d:\d\d:\d\d) (?P<action>Installed|Updated|Erased): "
                  r"(?P<pkg>\S+)")
_DNF = re.compile(r"^(?P<ts>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:Z|[+-]\d{2}:?\d{2})) SUBDEBUG (?P<action>Installed|Upgraded|"
                  r"Upgrade|Erase|Removed|Reinstalled|Downgraded): (?P<pkg>\S+)")
_MAC = re.compile(r"^(?P<ts>\d{4}-\d\d-\d\d \d\d:\d\d:\d\d[+-]\d\d(?::?\d\d)?) (?P<host>\S+) (?P<prog>[^\s\[:]+)"
                  r"(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$")
_INSTALLED = re.compile(r'PackageKit: Installed "(?P<pkg>[^"]*)" \(?"?(?P<new>[^")]*)')
_UNSIGNED = re.compile(r"Package Authoring Error|is not signed|untrusted (?:package|certificate)", re.IGNORECASE)


def _ts(text: str) -> int | None:
    try:
        d = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return int((d if d.tzinfo else d.replace(tzinfo=UTC)).timestamp()) * 10**9


def _ev(path: str, ts: int | None, *, mac: bool = False, attack: tuple[str, ...] = (), **data: Any) -> Artifact:
    data.setdefault("severity", "info")
    return Artifact(MAC_MODULE if mac else MODULE, KIND, path, ts, data, attack)


def dpkg(lines: Iterable[str], path: str) -> Iterator[Artifact]:
    for line in lines:
        if m := _DPKG.match(line):
            yield _ev(path, _ts(m["ts"]), action=m["action"], package=m["pkg"], old_version=m["old"],
                      version=m["new"], source="dpkg")


def _apt_run(f: dict[str, str], path: str, errors: list[str] | None) -> Iterator[Artifact]:
    if "Start-Date" not in f:
        return
    acts = {k.lower(): v for k, v in f.items() if k in ("Install", "Upgrade", "Remove", "Purge", "Reinstall",
                                                     "Downgrade")}
    pkgs = {a: [m[1] for m in re.finditer(r"(?<!\S)([^\s,]+) \(", v)] for a, v in acts.items()}
    for action, names in pkgs.items():
        bad = sum(len(name) > 1024 for name in names)
        if bad:
            if errors is not None:
                errors.append(f"{path}: {bad} oversized package name(s) in {action} at {f['Start-Date'][:40]}")
            pkgs[action] = [name for name in names if len(name) <= 1024]
    user = f.get("Requested-By", "")
    stamp = _ts(re.sub(r"\s+", " ", f["Start-Date"].strip()))
    common = {"action": ",".join(acts) or "none", "command": f.get("Commandline", "")[:2000],
              "user": user.split(" (")[0][:1000], "source": "apt"}
    count = sum(len(v) for v in pkgs.values())
    if count <= PACKAGES_PER_PART and sum(len(name) for names in pkgs.values() for name in names) <= PACKAGE_CHARS_PER_PART:
        yield _ev(path, stamp, **common, packages=pkgs, count=count)
        return
    # IPC bounds are per artifact, not per transaction. Keep each package and
    # its action; parts preserve the ordering of the source entries.
    segments: list[tuple[dict[str, list[str]], int]] = []
    part: dict[str, list[str]] = {}
    part_count = chars = 0
    for action, names in pkgs.items():
        for name in names:
            if part_count and (part_count >= PACKAGES_PER_PART or chars + len(name) > PACKAGE_CHARS_PER_PART):
                segments.append((part, part_count))
                part, part_count, chars = {}, 0, 0
            part.setdefault(action, []).append(name)
            part_count += 1
            chars += len(name)
    if part_count:
        segments.append((part, part_count))
    for idx, (part, part_count) in enumerate(segments, 1):
        yield _ev(path, stamp, **common, packages=part, count=part_count,
                  transaction_packages=count, transaction_part=idx, transaction_parts=len(segments))


def apt(text: str | Iterable[str], path: str, errors: list[str] | None = None) -> Iterator[Artifact]:
    f: dict[str, str] = {}
    keys = {"Start-Date", "Commandline", "Requested-By", "Install", "Upgrade", "Remove", "Purge", "Reinstall", "Downgrade"}
    for line in text.splitlines() if isinstance(text, str) else text:
        if not line.strip():
            yield from _apt_run(f, path, errors)
            f.clear()
        elif ": " in line:
            key, val = line.split(": ", 1)
            if key == "Start-Date" and f:
                yield from _apt_run(f, path, errors)
                f.clear()
            if key in keys:
                if key in f and errors is not None:
                    errors.append(f"{path}: repeated {key} in APT transaction; results may be incomplete")
                f[key] = val
    yield from _apt_run(f, path, errors)


def yum(lines: Iterable[str], path: str, year: int, month: int) -> Iterator[Artifact]:
    for line in lines:
        if m := _YUM.match(line):
            y = year - 1 if _MONTHS.get(m["mon"], 0) > month else year
            ts = _ts(f"{y}-{_MONTHS[m['mon']]:02d}-{int(m['day']):02d} {m['hms']}")
            yield _ev(path, ts, action=m["action"].lower(), package=m["pkg"], source="yum")


def dnf(lines: Iterable[str], path: str) -> Iterator[Artifact]:
    for line in lines:
        if m := _DNF.match(line):
            ts = m["ts"]
            ts = ts[:-2] + ":" + ts[-2:] if re.search(r"[+-]\d{4}$", ts) else ts
            yield _ev(path, _ts(ts), action=m["action"].lower(), package=m["pkg"], source="dnf")


def macos(lines: Iterable[str], path: str) -> Iterator[Artifact]:
    """PackageKit installs, the `installer` command (scripts, MDM, remote shells use it), unsigned packages."""
    for line in lines:
        m = _MAC.match(line)
        if m is None:
            continue
        msg, prog = m["msg"], m["prog"]
        common: dict[str, Any] = {"program": prog, "message": msg[:2000], "source": "install.log"}
        if t := _INSTALLED.search(msg):
            yield _ev(path, _ts(m["ts"]), mac=True, action="install", package=t["pkg"], version=t["new"], **common)
        elif prog == "installer" and msg.startswith("Package name is "):
            yield _ev(path, _ts(m["ts"]), mac=True, action="installer_cli", package=msg[16:].strip(), **common)
        elif _UNSIGNED.search(msg):
            yield _ev(path, _ts(m["ts"]), mac=True, attack=("T1553.001",), action="unsigned_package", severity="low", **common)


def _parse(kind: str, entries: Iterable[str], path: str, ref: datetime, errors: list[str]) -> Iterator[Artifact]:
    if kind == "dpkg":
        return dpkg(entries, path)
    if kind == "apt":
        return apt(entries, path, errors)
    if kind == "yum":
        return yum(entries, path, ref.year, ref.month)
    return dnf(entries, path) if kind == "dnf" else macos(entries, path)


def scan_packages(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    for e in entries:
        kind = next((k for k, rx in FILES.items() if rx.match(e.path)), None)
        if kind is None or e.kind != "file" or not e.allocated:
            continue
        ref = datetime.fromtimestamp((e.mtime_ns or 0) / 1e9, UTC)
        try:
            yield from _parse(kind, lines(fs, e, errors), e.path, ref, errors)
        except (OSError, EOFError, ValueError, zlib.error) as exc:
            errors.append(f"packages: {e.path}: {exc}")
