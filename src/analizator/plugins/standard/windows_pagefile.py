# FILE: src/analizator/plugins/standard/windows_pagefile.py
"""pagefile.sys / swapfile.sys (T-053): strings and PE images in swapped-out memory; detector `pagefile`.

Without the matching RAM image the pages cannot be mapped back to processes, so the file is read as
a stream of 4 KiB pages: zero pages are counted, ASCII and UTF-16LE text is searched for URLs,
e-mail addresses, IPv4 addresses, Windows paths, registry keys and command lines, and page-aligned
MZ/PE headers are listed. UTF-16LE is searched with the same byte patterns on the even and odd
byte planes (data[0::2], data[1::2]); a hit counts only if the other plane is all zeros there.
"""
import re
import struct
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from analizator.contracts.types import Artifact, FileEntry

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MODULE = "windows.pagefile"
NAMES = ("/pagefile.sys", "/swapfile.sys")
PAGE = 4096
CHUNK = 16 << 20
OVERLAP = 4096  # bytes re-read so strings across chunk boundaries are found
MAX_VALUE = 1024
MAX_UNIQUE = 50_000
MAX_EMIT = 2_000
MAX_PE = 5_000
# Every pattern starts with a literal, so the regex engine skips to candidates with a fast search
# (~1 GB/s) instead of trying each byte; the start of e-mails and paths is found by hand.
_PATH_CH = rb"[^\\/:*?\"<>|\x00-\x20\x7f-\xff]"
_DIR = rb"(?:Program Files(?: \(x86\))?|Documents and Settings|Common Files|" + _PATH_CH + rb"{1,255})"
_URL_CH = rb"[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{3,1000}"
PATTERNS: dict[str, re.Pattern[bytes]] = {
    "url": re.compile(rb"http(?:s)?://" + _URL_CH),
    "ftp": re.compile(rb"ftp://" + _URL_CH),
    "email": re.compile(rb"@[A-Za-z0-9\-]{1,63}(?:\.[A-Za-z0-9\-]{1,63}){0,8}\.[A-Za-z]{2,24}(?![A-Za-z0-9\-])"),
    "registry": re.compile(rb"HK(?:EY_LOCAL_MACHINE|EY_CURRENT_USER|EY_USERS|EY_CLASSES_ROOT|LM|CU|U|CR)"
                           rb"\\[\x20-\x7e]{1,500}"),
    "path": re.compile(rb":\\(?:" + _DIR + rb"\\){0,32}" + _PATH_CH + rb"{1,255}"),
    "ipv4": re.compile(rb"\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}"),  # first octet found by hand
}
# searched in a lower-cased copy; grouped by first letter, which measured faster than a flat alternation
COMMAND = re.compile(rb"p(?:owershell|wsh)|c(?:md\.exe|md /[ck]|ertutil)|r(?:undll32|egsvr32)|mshta|"
                     rb"b(?:itsadmin|cdedit)|w(?:mic|evtutil)|schtasks|vssadmin")
CATEGORIES = ("url", "email", "registry", "command", "path", "ipv4")
_LOCAL = frozenset(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._%+-")
_PRINT = frozenset(range(0x20, 0x7F))
_DIGIT = frozenset(b"0123456789")
_LETTER = frozenset(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
SUSPICIOUS = re.compile(r"(?i)-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{20,}|frombase64string|downloadstring|"
                        r"downloadfile|invoke-expression|\biex\b|-w(indowstyle)?\s+hidden|-nop\b|bypass|"
                        r"delete\s+shadows|shadowcopy\s+delete|wevtutil(\.exe)?\s+cl|recoveryenabled\s+no|"
                        r"urlcache|/transfer|scrobj\.dll|javascript:")
Reader = Callable[[int, int], bytes]


@dataclass(slots=True)
class PagefileStats:
    size: int = 0
    pages: int = 0
    zero_pages: int = 0
    found: dict[str, Counter[str]] = field(default_factory=lambda: {c: Counter() for c in CATEGORIES})
    first: dict[tuple[str, str], int] = field(default_factory=dict)
    pe: list[dict[str, Any]] = field(default_factory=list)
    truncated: set[str] = field(default_factory=set)

    def add(self, cat: str, value: str, offset: int) -> None:
        c = self.found[cat]
        if value in c or len(c) < MAX_UNIQUE:
            c[value] += 1
            self.first.setdefault((cat, value), offset)
        else:
            self.truncated.add(cat)


def _ipv4_ok(plane: bytes, s: int, e: int) -> bool:
    if (s and plane[s - 1] in b"0123456789.") or (e < len(plane) and plane[e] in b"0123456789."):
        return False
    parts = plane[s:e].split(b".")
    return parts[0] != b"0" and all(int(x) <= 255 and (x == b"0" or not x.startswith(b"0")) for x in parts)


def _back(plane: bytes, s: int, allowed: frozenset[int], limit: int, page: int) -> int:
    """Start of the run of `allowed` bytes ending at s, not crossing into the previous memory page."""
    i, floor = s, s - s % page
    while i > floor and s - i < limit and plane[i - 1] in allowed:
        i -= 1
    return i


def _hits(plane: bytes, limit: int, page: int) -> Iterator[tuple[str, int, int]]:
    """(category, start, end) of every candidate starting before `limit`."""
    for cat, pat in PATTERNS.items():
        for m in pat.finditer(plane, 0, limit + MAX_VALUE):
            s, e = m.span()
            if cat == "email":
                s = _back(plane, s, _LOCAL, 64, page)
                if s == m.start():
                    continue
            elif cat == "path":
                if s < 1 or plane[s - 1] not in _LETTER or (s > 1 and plane[s - 2] in _LETTER):
                    continue
                s -= 1
            elif cat == "ipv4":
                s = _back(plane, s, _DIGIT, 3, page)
                if s == m.start() or not _ipv4_ok(plane, s, e):
                    continue
            if s < limit:
                yield ("url" if cat == "ftp" else cat), s, e
    yield from _commands(plane, limit, page)


def _commands(plane: bytes, limit: int, page: int) -> Iterator[tuple[str, int, int]]:
    """Printable runs holding a command keyword (powershell, cmd /c, rundll32, ...)."""
    last = -1
    for m in COMMAND.finditer(plane.lower(), 0, limit + 16):
        i = m.start()
        if i >= limit:
            break
        if i < last:
            continue  # a second keyword of the same command line
        s, e = _back(plane, i, _PRINT, 260, page), i
        while e < len(plane) and e - s < MAX_VALUE and plane[e] in _PRINT:
            e += 1
        last = e
        yield "command", s, e


def _scan_plane(plane: bytes, other: bytes | None, base: int, step: int, shift: int, limit: int,
                st: PagefileStats) -> None:
    for cat, s, e in _hits(plane, limit, PAGE // step):
        if other is not None and other[s:e].strip(b"\0"):
            continue  # not UTF-16LE text: the high bytes are not zero
        value = plane[s:e].decode("ascii", "replace")[:MAX_VALUE].rstrip(".,;)'\"")
        st.add(cat, value, base + s * step + shift)


def _pe(page: bytes, offset: int) -> dict[str, Any] | None:
    if page[:2] != b"MZ" or len(page) < 0x40:
        return None
    lfanew = struct.unpack_from("<I", page, 0x3C)[0]
    if lfanew + 24 > len(page) or page[lfanew:lfanew + 4] != b"PE\0\0":
        return None
    machine, nsect, stamp, _, _, opt, chars = struct.unpack_from("<HHIIIHH", page, lfanew + 4)
    return {"offset": offset, "machine": f"{machine:#06x}", "sections": nsect, "pe_timestamp": stamp,
            "dll": bool(chars & 0x2000), "characteristics": f"{chars:#06x}"}


def analyze(read: Reader, size: int, start: int = 0, length: int | None = None) -> PagefileStats:
    end = size if length is None else min(size, start + length)
    st = PagefileStats(size=size)
    zero = bytes(PAGE)
    pos = start
    while pos < end:
        want = min(CHUNK, end - pos)
        request = min(want + OVERLAP, size - pos)
        data = read(pos, request)
        if len(data) != request:
            raise OSError(f"pagefile read at {pos:#x}: expected {request} bytes, got {len(data)}")
        own = want  # bytes of this chunk; the rest is overlap for the next one
        for p in range(0, own - PAGE + 1, PAGE):
            st.pages += 1
            page = data[p:p + PAGE]
            if page == zero:
                st.zero_pages += 1
            elif page[:2] == b"MZ" and len(st.pe) < MAX_PE and (pe := _pe(page, pos + p)):
                st.pe.append(pe)
        _scan_plane(data, None, pos, 1, 0, own, st)
        _scan_plane(data[0::2], data[1::2], pos, 2, 0, (own + 1) // 2, st)
        _scan_plane(data[1::2], data[2::2], pos, 2, 1, own // 2, st)
        pos += own
    return st


def artifacts(path: str, st: PagefileStats) -> Iterator[Artifact]:
    counts = {c: len(st.found[c]) for c in CATEGORIES}
    yield Artifact(MODULE, "pagefile_summary", path, None, {
        "severity": "info", "size": st.size, "pages": st.pages, "zero_pages": st.zero_pages,
        "zero_pct": round(100 * st.zero_pages / st.pages, 2) if st.pages else 0.0, "unique": counts,
        "pe_headers": len(st.pe), "truncated": sorted(st.truncated)})
    for cat in CATEGORIES:
        for value, n in st.found[cat].most_common(MAX_EMIT):
            bad = cat == "command" and SUSPICIOUS.search(value) is not None
            attack = (("T1059.001",) if "powershell" in value.lower() or "pwsh" in value.lower()
                      else ("T1059.003",)) if bad else ()
            yield Artifact(MODULE, f"pagefile_{cat}", path, None, {
                "severity": "medium" if bad else "info", "value": value, "count": n,
                "first_offset": st.first[(cat, value)]}, attack)
    for pe in st.pe:
        yield Artifact(MODULE, "pagefile_pe", path, None, {"severity": "info", **pe})


def scan_pagefile(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    for name in NAMES:
        try:
            e = fs.stat(name)
        except (OSError, LookupError, ValueError):
            continue
        if e.kind != "file" or not e.size:
            continue
        try:
            st = analyze(lambda o, n, p=name: fs.read(p, o, n), e.size)  # type: ignore[misc]
        except OSError as exc:
            errors.append(f"{name}: {exc}")
            continue
        yield from artifacts(name, st)
