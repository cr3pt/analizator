"""Read-only heuristics for the effects of ransomware, not for binaries or attribution."""

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field

from analizator.contracts.protocols import FileSystem
from analizator.contracts.types import Artifact, FileEntry

MODULE = "detect.ransomware"
NOTE_BYTES = 16_384
MAX_NOTES = 512
MAX_GROUPS = 4096
MAX_SAMPLES = 5
_TEXT = frozenset({"txt", "md", "html", "htm"})
_GENERIC = frozenset({"readme", "read_me"})
_STEM = re.compile(r"(?:how_to_|instructions_to_)?(?:decrypt|recover|restore)_(?:your_)?(?:files|data)"
                   r"|(?:decryption|decrypt|recovery|recover|restore|ransom)_(?:instructions|note)"
                   r"|(?:readme|read_me)_(?:to_)?(?:decrypt|recover|restore)(?:_(?:your_)?(?:files|data))?"
                   r"|how_to_decrypt|how_to_restore|how_to_recover")
_ENCRYPTION = re.compile(r"\b(?:files|data)\s+(?:(?:have\s+been|are|were)\s+)?encrypted\b"
                         r"|\b(?:encrypted your (?:files|data)|(?:pliki|dane) zostały zaszyfrowane)\b")
_DEMAND = re.compile(r"\b(?:ransom|bitcoin|btc|monero|payment|pay us|pay to decrypt|pay.{0,30}decrypt"
                     r"|okup(?:u)?|płatnoś(?:ć|ci))\b")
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


def _note_matches(data: bytes, html: bool) -> bool:
    encoding = "utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    text = data.decode(encoding, errors="replace")
    if "\x00" in text:
        return False
    if html:
        text = _TAGS.sub(" ", text)
    text = " ".join(text.casefold().split())
    return bool(_ENCRYPTION.search(text) and _DEMAND.search(text))


def scan_ransomware(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    """Collect bounded filename metadata before checking small candidate notes in the worker."""
    notes: dict[str, tuple[FileEntry, bool, bool]] = {}
    groups: dict[tuple[str, str], _Group] = {}
    truncated_notes = truncated_groups = False
    for entry in entries:
        if entry.kind != "file" or not entry.allocated or not entry.size:
            continue
        folder, _, name = entry.path.rpartition("/")
        if not name or ":" in name or len(entry.path) > 1024:
            continue
        name = name.casefold()
        prefix, _, suffix = name.rpartition(".")
        if suffix in _TEXT:
            stem = re.sub(r"[^a-z0-9]+", "_", prefix).strip("_")
            generic = stem in _GENERIC
            if (generic or _STEM.fullmatch(stem)) and entry.path not in notes:
                if len(notes) < MAX_NOTES:
                    notes[entry.path] = (entry, generic, suffix in {"htm", "html"})
                else:
                    truncated_notes = True
        if suffix in _BENIGN or not _SUFFIX.fullmatch(suffix):
            continue
        _, _, original = prefix.rpartition(".")
        if original not in _ORIGINAL:
            continue
        key = (folder, suffix)
        group = groups.get(key)
        if group is None:
            if len(groups) >= MAX_GROUPS:
                truncated_groups = True
                continue
            group = groups[key] = _Group()
        group.add(entry.path, original)

    corroboration: dict[str, tuple[str, _Group]] = {}
    for (folder, suffix), group in groups.items():
        current = corroboration.get(folder)
        if group.corroborates and (current is None
                                  or (-len(group.paths), suffix) < (-len(current[1].paths), current[0])):
            corroboration[folder] = suffix, group

    if truncated_notes or truncated_groups:
        errors.append("ransomware: candidate limit reached; coverage is partial")
    for path, (entry, generic, html) in notes.items():
        extra = corroboration.get(path.rpartition("/")[0])
        if generic and extra is None:
            continue
        try:
            size = min(entry.size, NOTE_BYTES)
            data = fs.read(path, 0, size)
            if len(data) != size:
                raise OSError("short read of candidate note")
        except (OSError, RuntimeError, ValueError) as exc:
            errors.append(f"{path}: ransomware note: {exc}")
            continue
        if not _note_matches(data, html):
            continue
        facts: dict[str, object] = {
            "severity": "high" if extra else "medium",
            "indicator": "note_claims_encryption_and_demands_payment",
            "verified_encryption": False,
            "timestamp_source": "note_mtime",
        }
        if extra:
            suffix, group = extra
            facts.update(added_suffix=suffix, nearby_files=sorted(group.paths),
                         original_extensions=sorted(group.original_types))
        yield Artifact(MODULE, "possible_ransomware_impact" if extra else "possible_ransom_note",
                       path, entry.mtime_ns, facts, ("T1486",) if extra else ())
