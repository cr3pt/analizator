# FILE: src/analizator/export_names.py
"""Output names for `export --keep-names` (T-064).

Evidence paths are attacker-controlled: every component is cleaned (no separators, no "." or "..",
no control/bidi characters, no Windows reserved names or trailing dots/spaces), bounded in length,
and made unique case-insensitively, so two evidence paths never land on the same host file and
nothing can escape the export directory.
"""
import re
import unicodedata

MAX_COMPONENT = 120  # bytes (UTF-8); keeps deep trees under host path limits
_BAD = re.compile(r'[\x00-\x1f\x7f<>:"/\\|?*]')
_RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}


def clean_component(name: str) -> str:
    name = "".join("_" if unicodedata.category(c) in ("Cf", "Cs", "Co") else c for c in name)
    name = _BAD.sub("_", name).rstrip(" .")
    if not name or set(name) <= {"."}:
        name = "_"
    if name.split(".")[0].upper() in _RESERVED:
        name = "_" + name
    raw = name.encode("utf-8")
    if len(raw) > MAX_COMPONENT:
        name = raw[:MAX_COMPONENT].decode("utf-8", "ignore").rstrip(" .") or "_"
    return name


class KeepNames:
    """Namer for RecoveryWriter: evidence path -> files/<clean path>; a clash gets ~N before the suffix."""

    def __init__(self, root: str = "files") -> None:
        self._root = root
        self._used: set[str] = set()
        self._dirs: dict[str, str] = {}  # cleaned parent of an evidence dir, so siblings share it

    def __call__(self, seq: int, path: str) -> str:
        parts = [p for p in path.split("/") if p]
        parent = self._dir(parts[:-1])
        leaf = clean_component(parts[-1] if parts else "_")
        return self._unique(f"{parent}/{leaf}")

    def _dir(self, parts: list[str]) -> str:
        key = "/".join(parts)
        if key not in self._dirs:
            parent = self._dir(parts[:-1]) if parts else self._root
            self._dirs[key] = parent if not parts else self._unique(f"{parent}/{clean_component(parts[-1])}")
        return self._dirs[key]

    def _unique(self, cand: str) -> str:
        base, n = cand, 1
        # NFC first: macOS file systems treat NFC and NFD spellings of a name as the same file.
        while unicodedata.normalize("NFC", cand).casefold() in self._used:
            n += 1
            head, dot, ext = base.rpartition(".")
            cand = f"{head}~{n}.{ext}" if dot and "/" not in ext and head.rsplit("/", 1)[-1] else f"{base}~{n}"
        self._used.add(unicodedata.normalize("NFC", cand).casefold())
        return cand
