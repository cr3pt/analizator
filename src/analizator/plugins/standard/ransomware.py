"""Read-only heuristics for the effects of ransomware, not for binaries or attribution."""

import codecs
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any

from analizator.contracts.protocols import FileSystem
from analizator.contracts.types import Artifact, FileEntry

# The class-based PyO3 API is kept for a later compatibility pass.  Python's
# bounded implementation remains authoritative for this parser until that API
# is validated on every supported CPython ABI.
_RansomSignals = None


MODULE = "detect.ransomware"
BLOCK_BYTES = 256 * 1024  # I/O granularity, never a file-size cutoff
MAX_SAMPLES = 5
_TEXT = frozenset({"txt", "md", "html", "htm"})
_STEM = re.compile(r"(?:how_to_|instructions_to_)?(?:decrypt|recover|restore)_(?:your_)?(?:files|data)"
                   r"|(?:decryption|decrypt|recovery|recover|restore|ransom)_(?:instructions|note)"
                   r"|(?:readme|read_me)_(?:to_)?(?:decrypt|recover|restore)(?:_(?:your_)?(?:files|data))?"
                   r"|how_to_decrypt|how_to_restore|how_to_recover")
_SIGNALS = {
    "decryption": re.compile(r"\bdecryption\b"),
    "decryption_id": re.compile(r"\bdecryption[ _:\-]{1,8}(?:id|identifier)\b"),
    "victim_id": re.compile(r"\b(?:your|personal|victim|unique|client|installation) (?:personal |unique )?"
                            r"(?:id|identifier|identification number)\b|\btwój identyfikator\b"),
    "encrypted": re.compile(r"\b(?:files|documents|data|network|system|computers?) "
                            r"(?:(?:ha(?:s|ve) been|are|is|was|were) )?(?:(?:now|safely|fully) )?encrypted\b"
                            r"|\bencrypted (?:all )?your (?:files|data|network)\b"
                            r"|\b(?:pliki|dane) (?:zostały |są )?zaszyfrowane\b"),
    "recovery": re.compile(r"\b(?:decrypt(?:or|er)|decryption (?:key|tool|software)|"
                           r"(?:decrypt|restore|recover|unlock) (?:all )?your (?:files|data)|"
                           r"klucz do odszyfrowania|odszyfrować (?:pliki|dane))\b"),
    "payment": re.compile(r"\b(?:ransom|bitcoin[s]?|btc|monero|xmr|payment|pay us|pay to decrypt|pay.{0,30}decrypt"
                          r"|okup(?:u)?|zapłać|płatnoś(?:ć|ci))\b"),
    "contact": re.compile(r"\b(?:contact us|write to us|send us|email us|skontaktuj się z nami|napisz do nas)\b"
                          r"|@[\w.-]{1,128}\.[a-z]{2,24}\b|\.onion\b"),
    "threat": re.compile(r"\b(?:publish|leak|sell|delete) (?:all )?your (?:files|data|documents)\b"
                         r"|\bdo not (?:rename|modify) (?:the |your )?encrypted files\b"),
}
# Cheap necessary substrings avoid repeated full regex walks of ordinary documents.
_HINTS = {
    "decryption": ("decryption",), "decryption_id": ("decryption",),
    "victim_id": (" id",), "encrypted": ("encrypted", "zaszyfrowane"),
    "recovery": ("decrypt", "restore", "recover", "unlock", "odszyfrow"),
    "payment": ("ransom", "bitcoin", "btc", "monero", "xmr", "pay", "okup", "zapłać", "płatnoś"),
    "contact": (" us", "@", ".onion", "skontaktuj", "napisz"),
    "threat": ("publish", "leak", "sell", "delete", "do not"),
}
_signals_rs = _RansomSignals([(k, v.pattern) for k, v in _SIGNALS.items()]) if _RansomSignals else None
_TAGS = re.compile(r"<[^>]{0,256}>")
_ORIGINAL = frozenset({"doc", "docx", "xls", "xlsx", "ppt", "pptx", "pdf", "jpg", "jpeg", "png", "txt",
                       "csv", "rtf", "odt", "ods", "mp4", "sql", "sqlite", "psd", "dwg", "py"})
_BENIGN = _ORIGINAL | frozenset({"bak", "backup", "old", "orig", "tmp", "temp", "part", "zip", "rar", "7z",
                                "tar", "gz", "xz", "bz2", "zst", "sig", "asc", "sha1", "sha256", "md5",
                                "json", "xml", "html", "log", "meta", "lnk", "gpg", "pgp", "age", "enc"})
_SUFFIX = re.compile(r"[a-z0-9][a-z0-9_-]{1,23}")


@dataclass(slots=True)
class _Group:
    paths: list[str] = field(default_factory=list)
    original_types: set[str] = field(default_factory=set)

    def add(self, path: str, original: str) -> None:
        if len(self.paths) < MAX_SAMPLES and path not in self.paths:
            self.paths.append(path)
        self.original_types.add(original)

    @property
    def corroborates(self) -> bool:
        return len(self.paths) >= 3 and len(self.original_types) >= 2


def _encoding(data: bytes) -> str:
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return "utf-16"
    sample = data[:512]
    for side, encoding in ((1, "utf-16-le"), (0, "utf-16-be")):
        if sample[side::2].count(0) > len(sample) // 4:
            return encoding
    return "utf-8-sig"


def _signals(fs: FileSystem, entry: FileEntry, html: bool) -> set[str]:
    found: set[str] = set()
    decoder = None
    tail = ""
    for offset in range(0, entry.size, BLOCK_BYTES):
        size = min(BLOCK_BYTES, entry.size - offset)
        data = fs.read(entry.path, offset, size)
        if len(data) != size:
            raise OSError("short read of candidate note")
        if decoder is None:
            decoder = codecs.getincrementaldecoder(_encoding(data))(errors="replace")
        final = offset + size == entry.size
        raw = tail + decoder.decode(data, final=final)
        tail = raw[-512:]  # preserve split tags, words and phrases
        text = _TAGS.sub(" ", raw) if html else raw
        text = " ".join(text.casefold().replace("*", "").replace("\x00", " ").split())
        # A word at the end of a non-final block might continue in the next block.
        if _signals_rs and text.isascii():
            found.update(_signals_rs.scan(text, final or raw[-1:].isspace()))
            continue
        for key, pattern in _SIGNALS.items():
            if key in found or not any(hint in text for hint in _HINTS[key]):
                continue
            match = pattern.search(text)
            if match and (final or match.end() < len(text) or raw[-1:].isspace()):
                found.add(key)
    return found


def _classify(signals: set[str], nearby: bool) -> str | None:
    if _signals_rs:
        return _signals_rs.classify(signals, nearby)
    encryption = "encrypted" in signals
    recovery = bool(signals & {"decryption", "recovery", "decryption_id"})
    pressure = bool(signals & {"payment", "threat"})
    identifiable = bool(signals & {"victim_id", "decryption_id"})
    contact = "contact" in signals
    if ((encryption and (pressure or contact or identifiable or nearby))
            or ("recovery" in signals and (pressure or contact))
            or (recovery and (pressure or contact) and (identifiable or nearby))
            or ("decryption_id" in signals and nearby)):
        return "possible_ransomware_impact" if nearby else "possible_ransom_note"
    if "decryption_id" in signals:
        return "ransomware_decryption_id"
    if "decryption" in signals:
        return "decryption_keyword"
    return None


def scan_ransomware(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str], *,
                    trace: Any = None) -> Iterator[Artifact]:
    """Read text during the walk, retaining only signals for directory-level correlation."""
    notes: dict[str, tuple[FileEntry, set[str]]] = {}
    groups: dict[tuple[str, str], _Group] = {}
    for entry in entries:
        if entry.kind != "file" or not entry.allocated or not entry.size:
            continue
        folder, _, name = entry.path.rpartition("/")
        prefix, dot, suffix = name.casefold().rpartition(".")
        if not dot:
            continue
        if suffix in _TEXT:
            html = suffix in {"htm", "html"}
            if html:
                stem = re.sub(r"[^a-z0-9]+", "_", prefix).strip("_")
                if stem not in {"readme", "read_me"} and not _STEM.fullmatch(stem):
                    continue
            if trace is not None:
                trace.record(entry, detector="ransomware", state="assigned")
            try:
                signals = _signals(fs, entry, html)
            except (OSError, RuntimeError, ValueError) as exc:
                if trace is not None:
                    trace.record(entry, detector="ransomware", state="failed", reason="read")
                errors.append(f"{entry.path}: ransomware note: {exc}")
                continue
            if trace is not None:
                trace.record(entry, detector="ransomware", state="checked")
            if signals & {"encrypted", "decryption", "recovery", "decryption_id"}:
                notes[entry.path] = entry, signals
            continue
        if suffix in _BENIGN or not _SUFFIX.fullmatch(suffix):
            continue
        _, _, original = prefix.rpartition(".")
        if original in _ORIGINAL:
            key = (folder, suffix)
            if key not in groups:
                groups[key] = _Group()
            groups[key].add(entry.path, original)

    corroboration: dict[str, tuple[str, _Group]] = {}
    for (folder, suffix), group in groups.items():
        current = corroboration.get(folder)
        if group.corroborates and (current is None
                                  or (-len(group.paths), suffix) < (-len(current[1].paths), current[0])):
            corroboration[folder] = suffix, group

    for path, (entry, signals) in notes.items():
        extra = corroboration.get(path.rpartition("/")[0])
        kind = _classify(signals, extra is not None)
        if kind is None:
            continue
        impact = kind == "possible_ransomware_impact"
        facts: dict[str, object] = {
            "severity": "high" if impact else "low" if kind == "decryption_keyword" else "medium",
            "indicator": kind, "matched_signals": sorted(signals),
            "verified_encryption": False, "timestamp_source": "note_mtime",
        }
        if impact and extra:
            suffix, group = extra
            facts.update(added_suffix=suffix, nearby_files=sorted(group.paths),
                         original_extensions=sorted(group.original_types))
        yield Artifact(MODULE, kind, path, entry.mtime_ns, facts, ("T1486",) if impact else ())
