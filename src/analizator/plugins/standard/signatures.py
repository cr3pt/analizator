"""File signature vs extension mismatch detection (ATT&CK T1036.008). Reads headers only."""
import struct
import zlib
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from typing import TYPE_CHECKING

from analizator.contracts.types import Artifact, FileEntry
from analizator.detect.macho import kind as macho_kind
from analizator.native_core import kernel
from analizator.scan_activity import Activity, span

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem
    from analizator.scan_history_trace import Trace

HEADER_LEN = 512
ATTACK_MASQ = "T1036.008"
TEXT_EXTS = frozenset({"txt", "csv", "log", "md", "json", "xml", "html", "htm"})
# Extensions used for many unrelated formats: no "unknown signature" finding for them.
GENERIC_EXTS = frozenset({"o", "so", "dll", "dat", "bin", "out"})


@dataclass(frozen=True, slots=True)
class Signature:
    name: str
    category: str
    magics: tuple[tuple[int, bytes], ...]
    exts: frozenset[str]
    lenient: bool = False
    validate: Callable[[bytes], bool] | None = None


def _e(s: str) -> frozenset[str]:
    return frozenset(s.split())


def _is_pe(h: bytes) -> bool:
    if len(h) < 64:
        return False
    lfanew = struct.unpack_from("<I", h, 0x3C)[0]
    return 64 <= lfanew <= 1 << 20


def _fat_macho(h: bytes) -> bool:
    return macho_kind(h) == "fat"


def _java(h: bytes) -> bool:
    return len(h) >= 8 and struct.unpack_from(">I", h, 4)[0] >= 45


def _tar_header(h: bytes) -> bool:
    if len(h) < 512:
        return False
    checksum = h[148:156].strip(b" \x00")
    if not checksum or any(byte not in b"01234567" for byte in checksum):
        return False
    return int(checksum, 8) == sum(h[:148]) + 8 * 32 + sum(h[156:512])


def _arj_header(h: bytes) -> bool:
    size = int.from_bytes(h[2:4], "little")
    end = 4 + size
    return (30 <= size <= 2600 and len(h) >= end + 4
            and zlib.crc32(h[4:end]) == int.from_bytes(h[end:end + 4], "little"))


def _empty_zip(h: bytes) -> bool:
    # EOCD only (no central directory) is a valid zero-member archive.
    return len(h) >= 22 and h[4:20] == bytes(16)


_MACHO_EXTS = _e("dylib so bundle o kext")
SIGNATURES: tuple[Signature, ...] = (
    Signature("pe", "executable", ((0, b"MZ"),), _e("exe dll sys scr ocx cpl efi drv mui"), False, _is_pe),
    Signature("elf", "executable", ((0, b"\x7fELF"),), _e("so o ko elf bin out axf"), False),
    Signature("macho", "executable", ((0, b"\xfe\xed\xfa\xce"),), _MACHO_EXTS),
    Signature("macho", "executable", ((0, b"\xfe\xed\xfa\xcf"),), _MACHO_EXTS),
    Signature("macho", "executable", ((0, b"\xce\xfa\xed\xfe"),), _MACHO_EXTS),
    Signature("macho", "executable", ((0, b"\xcf\xfa\xed\xfe"),), _MACHO_EXTS),
    Signature("macho-fat", "executable", ((0, b"\xca\xfe\xba\xbe"),), _MACHO_EXTS, False, _fat_macho),
    Signature("macho-fat", "executable", ((0, b"\xca\xfe\xba\xbf"),), _MACHO_EXTS),
    Signature("java-class", "executable", ((0, b"\xca\xfe\xba\xbe"),), _e("class"), False, _java),
    Signature("script", "executable", ((0, b"#!"),), _e("sh bash zsh py pl rb command tool php"), True),
    Signature("png", "image", ((0, b"\x89PNG\r\n\x1a\n"),), _e("png")),
    Signature("jpeg", "image", ((0, b"\xff\xd8\xff"),), _e("jpg jpeg jpe jfif")),
    Signature("gif", "image", ((0, b"GIF87a"),), _e("gif")),
    Signature("gif", "image", ((0, b"GIF89a"),), _e("gif")),
    Signature("bmp", "image", ((0, b"BM"),), _e("bmp dib"), True),
    Signature("pdf", "document", ((0, b"%PDF-"),), _e("pdf")),
    Signature("rtf", "document", ((0, b"{\\rtf"),), _e("rtf")),
    Signature("ole2", "document", ((0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"),), _e("doc xls ppt msi msg dot xlt pps")),
    Signature("zip", "archive", ((0, b"PK\x03\x04"),), _e("zip docx xlsx pptx jar war apk ipa odt ods odp epub xpi vsix whl egg kmz xlsm docm pptm")),
    Signature("zip", "archive", ((0, b"PK\x05\x06"),), _e("zip"), False, _empty_zip),
    Signature("tar", "archive", ((257, b"ustar"),), _e("tar"), False, _tar_header),
    Signature("arj", "archive", ((0, b"\x60\xea"),), _e("arj"), False, _arj_header),
    Signature("rar", "archive", ((0, b"Rar!\x1a\x07"),), _e("rar")),
    Signature("7z", "archive", ((0, b"7z\xbc\xaf\x27\x1c"),), _e("7z")),
    Signature("gzip", "archive", ((0, b"\x1f\x8b"),), _e("gz tgz svgz")),
    Signature("bzip2", "archive", ((0, b"BZh"),), _e("bz2 tbz2 tbz"), True),
    Signature("xz", "archive", ((0, b"\xfd7zXZ\x00"),), _e("xz txz")),
    Signature("xar", "archive", ((0, b"xar!"),), _e("pkg xar safariextz")),
    Signature("mp4", "media", ((4, b"ftyp"),), _e("mp4 m4a m4v mov 3gp heic heif avif f4v")),
    Signature("mp3", "media", ((0, b"ID3"),), _e("mp3"), True),
    Signature("riff", "media", ((0, b"RIFF"),), _e("wav avi webp")),
    Signature("sqlite", "database", ((0, b"SQLite format 3\x00"),), _e("db sqlite sqlite3 db3"), True),
    Signature("bplist", "data", ((0, b"bplist0"),), _e("plist"), True),
    Signature("evtx", "windows", ((0, b"ElfFile\x00"),), _e("evtx evt_")),
    Signature("minidump", "windows", ((0, b"MDMP"),), _e("dmp mdmp"), True),
    Signature("mysql-binlog", "database", ((0, b"\xfebin"),), _e("binlog mysqlbin"), True),
    Signature("registry", "windows", ((0, b"regf"),), _e("dat hve")),
    Signature("lnk", "windows", ((0, b"L\x00\x00\x00\x01\x14\x02\x00"),), _e("lnk")),
)
KNOWN_EXTS: frozenset[str] = frozenset(
    e for s in SIGNATURES if not s.lenient for e in s.exts
) | frozenset(e for s in SIGNATURES if s.category in {"image", "document", "media"} for e in s.exts)


@dataclass(frozen=True, slots=True)
class Mismatch:
    path: str
    extension: str
    detected: str
    category: str
    severity: str
    reason: str


def _matches(sig: Signature, h: bytes) -> bool:
    if not all(h[o : o + len(m)] == m for o, m in sig.magics):
        return False
    return sig.validate(h) if sig.validate else True


# Preserve rule priority, including offset-based matches such as MP4.
_BY_FIRST = tuple(tuple(s for s in SIGNATURES if s.magics[0][0] or s.magics[0][1][0] == b)
                  for b in range(256))


_validators = kernel("HeaderRules")
_headers = _validators([s.validate.__name__ if s.validate else "" for s in SIGNATURES]) if _validators else None
_matcher = kernel("Signatures")
_native_rules = _matcher([s.magics for s in SIGNATURES]) if _matcher else None


def identify(header: bytes) -> Signature | None:
    if not header:
        return None
    if _native_rules is not None and type(header) is bytes:
        indices = _native_rules.matches(header)
        if _headers:
            selected = _headers.identify(header, indices)
            return None if selected is None else SIGNATURES[selected]
        for index in indices:
            sig = SIGNATURES[index]
            if not sig.validate or sig.validate(header):
                return sig
        return None
    for sig in _BY_FIRST[header[0]]:
        if _matches(sig, header):
            return sig
    return None


def _extension(path: str) -> str:
    name = path.rsplit("/", 1)[-1]
    return name.rsplit(".", 1)[-1].lower() if "." in name.strip(".") else ""


def check(path: str, header: bytes) -> Mismatch | None:
    ext = _extension(path)
    return _compare(path, ext, identify(header)) if header and ext else None


def _compare(path: str, ext: str, sig: Signature | None) -> Mismatch | None:
    if sig is None:
        if ext in KNOWN_EXTS and ext not in GENERIC_EXTS:
            return Mismatch(path, ext, "unknown", "unknown", "info",
                            f"extension .{ext} has no matching signature")
        return None
    if ext in sig.exts:
        return None
    if sig.lenient and ext not in KNOWN_EXTS | TEXT_EXTS:
        return None
    disguised = sig.category == "executable" and ext in KNOWN_EXTS | TEXT_EXTS
    severity = "high" if disguised else "medium"
    return Mismatch(path, ext, sig.name, sig.category, severity,
                    f"content is {sig.name} but extension is .{ext}")


def scan_signatures(
    fs: FileSystem, entries: Iterable[FileEntry], errors: list[str] | None = None, *,
    activity: Activity | None = None,
    minidumps: bool = False, evtx: bool = False, trace: Trace | None = None,
) -> Iterator[Artifact]:
    from analizator.detect.disguised_name import extensions, shortcut_target

    read_header = getattr(fs, "read_header", None)
    if evtx:
        from analizator.plugins.standard import windows_evtx
    for e in entries:
        if trace is not None and e.kind == "file":
            trace.record(e, detector="signatures", state="assigned")
        if e.kind != "file" or not e.allocated:
            if trace is not None and e.kind == "file":
                named = e.size >= 4096 and e.path.casefold().endswith((".evtx", ".evt_"))
                trace.record(e, file_type="unallocated_evtx" if named else None,
                             detector="signatures", state="skipped", reason="unallocated")
            # Keep standard EVTX coverage of recoverable named entries.
            if evtx and windows_evtx.is_evtx(e):
                yield from windows_evtx.scan_evtx_file(fs, e, errors if errors is not None else [])
            continue
        if pair := extensions(e.path):
            pretend, actual = pair
            yield Artifact("detect.signature", "disguised_executable_name", e.path, e.mtime_ns,
                           {"severity": "high", "looks_like": pretend, "extension": actual,
                            "reason": "The name looks like a document, but ends in an executable or script extension"},
                           (ATTACK_MASQ,))
        if (sibling := shortcut_target(e.path)) and (stat := getattr(fs, "stat", None)):
            try:
                folder = stat(sibling)
            except OSError:
                folder = None
            if folder is not None and folder.kind == "dir" and folder.allocated:
                yield Artifact("detect.signature", "shortcut_named_like_folder", e.path, e.mtime_ns,
                               {"severity": "high", "matching_directory": folder.path,
                                "reason": "A Windows shortcut has the same name as a sibling directory"},
                               (ATTACK_MASQ,))
        ext = _extension(e.path)
        minidump_candidate = minidumps and e.size >= 32
        evtx_candidate = evtx and e.size >= 4096
        if not e.size or not (ext or minidump_candidate or evtx_candidate or trace is not None):
            if trace is not None:
                trace.record(e, file_type="empty", detector="signatures", state="skipped", reason="empty")
            continue
        try:
            with span(activity, "signatures", e.path):
                n = HEADER_LEN if ext or trace is not None else 128 if evtx_candidate else 32
                n = min(n, e.size)
                header = read_header(e, n) if read_header else fs.read(e.path, 0, n)
                if len(header) != n:
                    raise OSError(f"header read: expected {n} bytes, got {len(header)}")
                sig = identify(header) if ext or trace is not None else None
                m = _compare(e.path, ext, sig) if ext else None
        except OSError as exc:
            if trace is not None:
                trace.record(e, file_type="unavailable", detector="signatures", state="failed", reason="read")
            if errors is not None:
                errors.append(f"{e.path}: {exc}")
                if minidump_candidate:
                    errors.append(f"{e.path}: minidump: {exc}")
                if evtx_candidate and windows_evtx.is_evtx(e):
                    errors.append(f"evtx: {e.path}: {exc}"[:300])
            continue
        if trace is not None:
            trace.record(e, file_type=sig.name if sig else "unknown", detector="signatures", state="checked")
        if m is not None:
            yield Artifact(
                "detect.signature", "extension_mismatch", e.path, e.mtime_ns,
                {"extension": m.extension, "detected": m.detected, "category": m.category,
                 "severity": m.severity, "reason": m.reason},
                (ATTACK_MASQ,) if m.severity == "high" else (),
            )
        if minidump_candidate:
            from analizator.plugins.standard.windows_minidump import classify

            yield from classify(fs, e, header, errors if errors is not None else [])
        if evtx_candidate and header.startswith(windows_evtx.FILE_MAGIC):
            yield from windows_evtx.scan_evtx_file(
                fs, e, errors if errors is not None else [], header=header,
                discovered=not windows_evtx.is_evtx(e), discovery="standard_header")
