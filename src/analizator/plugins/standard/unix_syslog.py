# FILE: src/analizator/plugins/standard/unix_syslog.py
"""General syslog files (T-057a), detector `syslog`: every line as `syslog_entry`.

Linux /var/log/syslog, messages, kern.log, daemon.log, user.log, cron(.log), mail.log/maillog,
ufw.log (plain, rotated .N, .gz, .bz2) and macOS /private/var/log/system.log. auth.log/secure stay
with the `authlog` detector (classified ssh/sudo/su events). Classic lines keep the wall time and get only a year hint
from the file's mtime, like auth logs. A few messages are tagged on their own (`event`): USB
devices, OOM kills, segfaults, firewall blocks, promiscuous mode, cron commands, kernel boot.
Sigma rules with service syslog/<program> see these lines (detect/sigma_match.py).
"""
import re
import zlib
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from analizator.contracts.types import Artifact, FileEntry
from analizator.plugins.standard.unix_auth import _MONTHS, _RFC, _SYSLOG, MAX_FILE, _text, log_clock

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MODULE, MAC_MODULE = "linux.syslog", "macos.syslog"
KIND = "syslog_entry"
MAX_EVENTS = 2_000_000
SYSLOG_FILE = re.compile(r"^(?:/private)?/var/log/(?:syslog|messages|kern\.log|daemon\.log|user\.log|cron|cron\.log|"
                         r"mail\.log|maillog|ufw\.log|system\.log)(?:[.-]\d+)?(?:\.gz|\.bz2)?$")
_SYSLOG_LOOSE = re.compile(r"^(?P<mon>[A-Z][a-z]{2}) +(?P<day>\d{1,2}) (?P<hms>\d\d:\d\d:\d\d) (?P<host>\S+) "
                           r"(?P<prog>[^\s\[:]+)(?:\[(?P<pid>\d+)\])?(?: <\w+>)?: (?P<msg>.*)$")
_TAGS: tuple[tuple[str | None, re.Pattern[str], str, tuple[str, ...], str], ...] = (
    ("kernel", re.compile(r"usb \S+: New USB device found, idVendor=(?P<vendor>\w+), idProduct=(?P<product>\w+)"),
     "usb_device", (), "info"),
    ("kernel", re.compile(r"usb \S+: (?:Product|Manufacturer|SerialNumber): (?P<value>.+)"), "usb_device_info", (), "info"),
    ("kernel", re.compile(r"Out of memory: Kill(?:ed)? process (?P<pid2>\d+) \((?P<comm>[^)]*)\)"), "oom_kill", (), "low"),
    ("kernel", re.compile(r"(?P<comm>\S+)\[(?P<pid2>\d+)\]: segfault at"), "segfault", (), "low"),
    ("kernel", re.compile(r"\[UFW BLOCK\].*?SRC=(?P<src>\S+) DST=(?P<dst>\S+).*?PROTO=(?P<proto>\S+)"
                          r"(?:.*?DPT=(?P<dport>\d+))?"), "firewall_block", (), "info"),
    ("kernel", re.compile(r"device (?P<iface>\S+) entered promiscuous mode"), "promiscuous_mode", ("T1040",), "low"),
    ("kernel", re.compile(r"Linux version (?P<version>\S+)"), "boot", (), "info"),
    (None, re.compile(r"^\((?P<user>[^)]+)\) CMD \((?P<command>.*)\)$"), "cron_command", ("T1053.003",), "info"),
)


def tag(prog: str, msg: str) -> tuple[str, dict[str, str], tuple[str, ...], str] | None:
    p = prog.lower()
    for want, rx, kind, attack, sev in _TAGS:
        if want is not None and p != want:
            continue
        if want is None and p not in ("cron", "crond", "/usr/sbin/cron"):
            continue
        m = rx.search(msg)
        if m:
            return kind, {k.rstrip("2"): v[:1000] for k, v in m.groupdict().items() if v is not None}, attack, sev
    return None


def entries_of(lines: Iterable[str], path: str, year: int, mtime_month: int) -> Iterator[Artifact]:
    module = MAC_MODULE if "/system.log" in path else MODULE
    for line in lines:
        m = _SYSLOG_LOOSE.match(line) or _SYSLOG.match(line) or _RFC.match(line)
        if m is None:
            continue
        mon = m.groupdict().get("mon")
        y = year - 1 if mon and _MONTHS.get(mon, 0) > mtime_month else year
        prog, msg = m["prog"], m["msg"]
        data: dict[str, object] = {"severity": "info", "host": m["host"][:255], "program": prog[:255],
                                   "pid": int(m["pid"]) if m["pid"] else None, "message": msg[:4000]}
        attack: tuple[str, ...] = ()
        hit = tag(prog, msg)
        if hit is not None:
            kind, fields, attack, sev = hit
            data.update({"event": kind, "severity": sev, **fields})
        stamp, clock = log_clock(m, y)
        yield Artifact(module, KIND, path, stamp, {**data, **clock}, attack)


def scan_syslog(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    left = MAX_EVENTS
    for e in entries:
        if e.kind != "file" or not e.allocated or not SYSLOG_FILE.match(e.path):
            continue
        try:
            if e.size > MAX_FILE:
                raise OSError(f"{e.size} bytes exceeds {MAX_FILE}")
            body = _text(fs.read(e.path, 0, e.size), e.path)
        except (OSError, EOFError, ValueError, zlib.error) as exc:
            errors.append(f"syslog: {e.path}: {exc}")
            continue
        ref = datetime.fromtimestamp((e.mtime_ns or 0) / 1e9, UTC)
        for art in entries_of(body.splitlines(), e.path, ref.year, ref.month):
            yield art
            left -= 1
            if left <= 0:
                errors.append(f"syslog: limit of {MAX_EVENTS} lines reached")
                return
