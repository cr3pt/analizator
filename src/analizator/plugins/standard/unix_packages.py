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

from analizator.contracts.types import Artifact, FileEntry
from analizator.plugins.standard.unix_auth import _MONTHS, MAX_FILE, _text

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MODULE, MAC_MODULE = "linux.packages", "macos.packages"
KIND = "package_event"
MAX_EVENTS = 500_000
MAX_PACKAGES = 200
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


def apt(text: str, path: str) -> Iterator[Artifact]:
    for block in re.split(r"\n\s*\n", text):
        f = dict(line.split(": ", 1) for line in block.strip().splitlines() if ": " in line)
        if "Start-Date" not in f:
            continue
        acts = {k.lower(): v for k, v in f.items() if k in ("Install", "Upgrade", "Remove", "Purge", "Reinstall",
                                                             "Downgrade")}
        pkgs = {a: re.findall(r"(\S+?) \(", v)[:MAX_PACKAGES] for a, v in acts.items()}
        user = f.get("Requested-By", "")
        yield _ev(path, _ts(re.sub(r"\s+", " ", f["Start-Date"].strip())), action=",".join(acts) or "none",
                  command=f.get("Commandline", "")[:2000], user=user.split(" (")[0], packages=pkgs,
                  count=sum(len(v) for v in pkgs.values()), source="apt")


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


def _parse(kind: str, text: str, path: str, ref: datetime) -> Iterator[Artifact]:
    lines = text.splitlines()
    if kind == "dpkg":
        return dpkg(lines, path)
    if kind == "apt":
        return apt(text, path)
    if kind == "yum":
        return yum(lines, path, ref.year, ref.month)
    return dnf(lines, path) if kind == "dnf" else macos(lines, path)


def scan_packages(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    left = MAX_EVENTS
    for e in entries:
        kind = next((k for k, rx in FILES.items() if rx.match(e.path)), None)
        if kind is None or e.kind != "file" or not e.allocated:
            continue
        try:
            if e.size > MAX_FILE:
                raise OSError(f"{e.size} bytes exceeds {MAX_FILE}")
            text = _text(fs.read(e.path, 0, e.size), e.path)
        except (OSError, EOFError, ValueError, zlib.error) as exc:
            errors.append(f"packages: {e.path}: {exc}")
            continue
        ref = datetime.fromtimestamp((e.mtime_ns or 0) / 1e9, UTC)
        for art in _parse(kind, text, e.path, ref):
            yield art
            left -= 1
            if left <= 0:
                errors.append(f"packages: limit of {MAX_EVENTS} events reached")
                return
