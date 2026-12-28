# FILE: src/analizator/plugins/standard/unix_logins.py
"""Login records (T-057b), detector `logins`: Linux utmp/wtmp/btmp and lastlog.

wtmp (/var/log/wtmp*): logins, logouts, boots, run levels; btmp (/var/log/btmp*): failed logins;
utmp (/run/utmp, /var/run/utmp): sessions open when the image was taken. glibc `struct utmp`,
384 bytes, 32-bit times (x86_64, aarch64, i386 alike). lastlog (/var/log/lastlog): a sparse array
of 292-byte records indexed by uid; only uids from /etc/passwd (or the first 65536) are read, never
the whole sparse file. macOS keeps login history in Unified Logs / utmpx, not here.
"""
import bz2
import ipaddress
import re
import struct
import zlib
from collections.abc import Iterable, Iterator
from typing import TYPE_CHECKING

from analizator.contracts.types import Artifact, FileEntry

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MODULE = "linux.logins"
UTMP_SIZE, LASTLOG_SIZE = 384, 292
MAX_FILE = 256 << 20
MAX_UIDS = 65536
TYPES = {1: "run_level", 2: "boot", 3: "new_time", 4: "old_time", 5: "init", 6: "login", 7: "user", 8: "dead",
         9: "accounting"}
UTMP_FILE = re.compile(r"^/(?:var/log/(?P<kind>wtmp|btmp)(?:[.-]\d+)?(?:\.gz|\.bz2)?|(?:var/)?run/utmp)$")
LASTLOG = "/var/log/lastlog"
PASSWD = "/etc/passwd"


def _raw(data: bytes, path: str) -> bytes:
    if path.endswith(".gz"):
        return zlib.decompressobj(31).decompress(data, MAX_FILE)
    if path.endswith(".bz2"):
        return bz2.BZ2Decompressor().decompress(data, MAX_FILE)
    return data


def _s(b: bytes) -> str:
    return b.split(b"\0", 1)[0].decode("utf-8", "backslashreplace")


def _ip(raw: bytes) -> str:
    if raw == bytes(16):
        return ""
    if raw[4:] == bytes(12):
        return str(ipaddress.IPv4Address(raw[:4]))
    return str(ipaddress.IPv6Address(raw))


def parse_utmp(data: bytes) -> Iterator[dict[str, object]]:
    for off in range(0, len(data) - UTMP_SIZE + 1, UTMP_SIZE):
        rec = data[off:off + UTMP_SIZE]
        ut_type, pid = struct.unpack_from("<hxxi", rec)
        if ut_type not in TYPES:
            continue
        sec, usec = struct.unpack_from("<iI", rec, 340)
        term, exit_ = struct.unpack_from("<hh", rec, 332)
        yield {"type": TYPES[ut_type], "pid": pid, "line": _s(rec[8:40]), "id": _s(rec[40:44]),
               "user": _s(rec[44:76]), "host": _s(rec[76:332]), "ip": _ip(rec[348:364]),
               "session": struct.unpack_from("<i", rec, 336)[0], "exit": [term, exit_],
               "time_ns": sec * 1_000_000_000 + min(usec, 999_999) * 1000 if sec > 0 else None, "offset": off}


def _record(path: str, kind: str, r: dict[str, object]) -> Artifact:
    ts = r.pop("time_ns")
    remote = bool(r["host"]) and r["type"] == "user"
    attack: tuple[str, ...]
    if kind == "btmp":
        ev, attack, sev = "failed_login", ("T1110",), "low"
    elif r["type"] == "user":
        ev, attack, sev = "login", ("T1078",) if remote else (), "medium" if remote and r["user"] == "root" else "info"
    else:
        ev, attack, sev = str(r["type"]), (), "info"
    return Artifact(MODULE, "login_record", path, ts if isinstance(ts, int) else None,
                    {"severity": sev, "event": ev, "source": kind, "remote": remote, **r}, attack)


def _uids(fs: FileSystem, errors: list[str]) -> dict[int, str]:
    try:
        body = bytes(fs.read(PASSWD, 0, 1 << 20)).decode("utf-8", "replace")
    except (OSError, ValueError, FileNotFoundError):
        return {}
    out = {}
    for line in body.splitlines():
        parts = line.split(":")
        if len(parts) >= 3 and parts[2].isdigit() and int(parts[2]) < 1 << 32:
            out[int(parts[2])] = parts[0]
    return out


def parse_lastlog(read: object, size: int, uids: dict[int, str]) -> Iterator[tuple[int, int, str, str]]:
    """(uid, time s, line, host) of every set record; read(off, n) -> bytes."""
    wanted = sorted(uids) if uids else range(min(size // LASTLOG_SIZE, MAX_UIDS))
    for uid in wanted:
        off = uid * LASTLOG_SIZE
        if off + LASTLOG_SIZE > size:
            continue
        rec = read(off, LASTLOG_SIZE)  # type: ignore[operator]
        t, = struct.unpack_from("<i", rec)
        if t > 0:
            yield uid, t, _s(rec[4:36]), _s(rec[36:292])


def scan_logins(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    lastlog: FileEntry | None = None
    for e in entries:
        if e.kind != "file" or not e.allocated:
            continue
        if e.path == LASTLOG:
            lastlog = e
            continue
        m = UTMP_FILE.match(e.path)
        if m is None:
            continue
        try:
            if e.size > MAX_FILE:
                raise OSError(f"{e.size} bytes exceeds {MAX_FILE}")
            data = _raw(bytes(fs.read(e.path, 0, e.size)), e.path)
        except (OSError, EOFError, ValueError, zlib.error) as exc:
            errors.append(f"logins: {e.path}: {exc}")
            continue
        for r in parse_utmp(data):
            yield _record(e.path, m["kind"] or "utmp", r)
    if lastlog is not None and lastlog.size:
        uids = _uids(fs, errors)
        for uid, t, line, host in parse_lastlog(lambda o, n: bytes(fs.read(LASTLOG, o, n)), lastlog.size, uids):
            yield Artifact(MODULE, "lastlog", LASTLOG, t * 1_000_000_000, {
                "severity": "info", "uid": uid, "user": uids.get(uid, ""), "line": line, "host": host})
