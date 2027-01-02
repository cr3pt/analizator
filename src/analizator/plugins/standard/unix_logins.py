# FILE: src/analizator/plugins/standard/unix_logins.py
"""Login records (T-057b), detector `logins`: Linux utmp/wtmp/btmp and lastlog.

wtmp (/var/log/wtmp*): logins, logouts, boots, run levels; btmp (/var/log/btmp*): failed logins;
utmp (/run/utmp, /var/run/utmp): sessions open when the image was taken. glibc `struct utmp`,
384 bytes, 32-bit times (x86_64, aarch64, i386 alike). lastlog (/var/log/lastlog): a sparse array
of 292-byte records indexed by uid. Verified sparse file holes on ext are skipped; every other
record is read in chunks, and /etc/passwd is used only to label UIDs. macOS keeps
login history in Unified Logs / utmpx, not here.
"""
import ipaddress
import re
import struct
import zlib
from collections.abc import Callable, Iterable, Iterator
from typing import TYPE_CHECKING

from analizator.artifacts.unix_log_stream import fixed_records, lines
from analizator.contracts.types import Artifact, FileEntry
from analizator.native_core import kernel

_utmp_record = kernel("utmp_record")


if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MODULE = "linux.logins"
UTMP_SIZE, LASTLOG_SIZE = 384, 292
LASTLOG_BLOCK_RECORDS = 1024
TYPES = {1: "run_level", 2: "boot", 3: "new_time", 4: "old_time", 5: "init", 6: "login", 7: "user", 8: "dead",
         9: "accounting"}
UTMP_FILE = re.compile(r"^/(?:var/log/(?P<kind>wtmp|btmp)(?:[.-]\d+)?(?:\.gz|\.bz2)?|(?:var/)?run/utmp)$")
LASTLOG = "/var/log/lastlog"
PASSWD = "/etc/passwd"


def _s(b: bytes) -> str:
    return b.split(b"\0", 1)[0].decode("utf-8", "backslashreplace")


def _ip(raw: bytes) -> str:
    if raw == bytes(16):
        return ""
    if raw[4:] == bytes(12):
        return str(ipaddress.IPv4Address(raw[:4]))
    return str(ipaddress.IPv6Address(raw))


def _utmp(rec: bytes, offset: int) -> dict[str, object] | None:
    if _utmp_record and type(rec) is bytes and len(rec) >= 364 and offset >= 0:
        return _utmp_record(rec, offset, TYPES, _ip)
    ut_type, pid = struct.unpack_from("<hxxi", rec)
    if ut_type not in TYPES:
        return None
    sec, usec = struct.unpack_from("<iI", rec, 340)
    term, exit_ = struct.unpack_from("<hh", rec, 332)
    return {"type": TYPES[ut_type], "pid": pid, "line": _s(rec[8:40]), "id": _s(rec[40:44]),
            "user": _s(rec[44:76]), "host": _s(rec[76:332]), "ip": _ip(rec[348:364]),
            "session": struct.unpack_from("<i", rec, 336)[0], "exit": [term, exit_],
            "time_ns": sec * 1_000_000_000 + min(usec, 999_999) * 1000 if sec > 0 else None, "offset": offset}


def parse_utmp(data: bytes) -> Iterator[dict[str, object]]:
    for off in range(0, len(data) - UTMP_SIZE + 1, UTMP_SIZE):
        if (rec := _utmp(data[off:off + UTMP_SIZE], off)) is not None:
            yield rec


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


def _uids(fs: FileSystem, entry: FileEntry | None, errors: list[str]) -> dict[int, str]:
    if entry is None and (stat := getattr(fs, "stat", None)) is not None:
        try:
            entry = stat(PASSWD)
        except FileNotFoundError:
            return {}
        except (OSError, ValueError) as exc:
            errors.append(f"{PASSWD}: UID labels unavailable: {exc}")
    if entry is None or entry.kind != "file" or not entry.allocated:
        return {}
    out = {}
    try:
        for line in lines(fs, entry, errors):
            parts = line.split(":")
            if len(parts) >= 3 and parts[2].isascii() and parts[2].isdigit() and len(parts[2]) <= 10:
                uid = int(parts[2])
                if uid < 1 << 32:
                    out[uid] = parts[0]
    except (OSError, ValueError) as exc:
        errors.append(f"{PASSWD}: UID labels incomplete: {exc}")
    return out


def _record_ranges(ranges: Iterable[tuple[int, int]], size: int) -> Iterator[tuple[int, int]]:
    start = end = 0
    for first, last in ranges:
        lo, hi = max(0, first // LASTLOG_SIZE), min(size // LASTLOG_SIZE, (last + LASTLOG_SIZE - 1) // LASTLOG_SIZE)
        if lo >= hi:
            continue
        if lo > end:
            if end > start:
                yield start, end
            start = lo
        end = max(end, hi)
    if end > start:
        yield start, end


def parse_lastlog(read: Callable[[int, int], bytes], size: int, _uids: dict[int, str],
                  *, ranges: Iterable[tuple[int, int]] | None = None,
                  errors: list[str] | None = None) -> Iterator[tuple[int, int, str, str]]:
    """(uid, time, line, host) from every complete record touching a logical data range."""
    if size % LASTLOG_SIZE and errors is not None:
        errors.append(f"{LASTLOG}: incomplete record at byte {size // LASTLOG_SIZE * LASTLOG_SIZE}")
    for first, last in _record_ranges([(0, size)] if ranges is None else ranges, size):
        for uid in range(first, last, LASTLOG_BLOCK_RECORDS):
            off = uid * LASTLOG_SIZE
            length = min(last - uid, LASTLOG_BLOCK_RECORDS) * LASTLOG_SIZE
            try:
                block = read(off, length)
                if len(block) != length:
                    raise OSError("incomplete logical block")
            except (OSError, ValueError) as exc:
                if errors is None:
                    raise
                errors.append(f"{LASTLOG}: bytes [{off}, {off + length}) not examined: {exc}")
                continue
            if not block.strip(b"\0"):
                continue
            for i in range(0, length, LASTLOG_SIZE):
                t, = struct.unpack_from("<i", block, i)
                if t > 0:
                    yield uid + i // LASTLOG_SIZE, t, _s(block[i+4:i+36]), _s(block[i+36:i+292])


def scan_logins(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    lastlog: FileEntry | None = None
    passwd: FileEntry | None = None
    for e in entries:
        if e.kind != "file" or not e.allocated:
            continue
        if e.path == PASSWD:
            passwd = e
        if e.path == LASTLOG:
            lastlog = e
            continue
        m = UTMP_FILE.match(e.path)
        if m is None:
            continue
        try:
            for offset, raw in fixed_records(fs, e, UTMP_SIZE):
                if (r := _utmp(raw, offset)) is not None:
                    yield _record(e.path, m["kind"] or "utmp", r)
        except (OSError, EOFError, ValueError, zlib.error) as exc:
            errors.append(f"logins: {e.path}: {exc}")
    if lastlog is not None and lastlog.size:
        uids = _uids(fs, passwd, errors)
        sparse = getattr(fs, "logical_data_ranges", None)
        ranges = sparse(lastlog) if sparse is not None else None
        for uid, t, line, host in parse_lastlog(lambda o, n: bytes(fs.read(LASTLOG, o, n)), lastlog.size, uids,
                                               ranges=ranges, errors=errors):
            yield Artifact(MODULE, "lastlog", LASTLOG, t * 1_000_000_000, {
                "severity": "info", "uid": uid, "user": uids.get(uid, ""), "line": line, "host": host})
