# FILE: src/analizator/detect/search.py
"""Full-text and regex search over file contents (T-032), run inside the worker.

Text patterns are searched as UTF-8 and UTF-16LE bytes (ignore_case = ASCII case folding);
regex patterns are Python `re` byte patterns over the raw content (UTF-8 view). Files are read
in 1 MiB windows overlapping by OVERLAP bytes, so a match longer than OVERLAP that crosses a
window edge can be missed. Hits are capped per file and in total; the worker's CPU limit bounds
pathological regexes.
"""
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from analizator.contracts.types import Artifact, FileEntry

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MODULE = "search"
CHUNK = 1 << 20
OVERLAP = 4096
CONTEXT = 48
MAX_PATTERNS = 32
MAX_PATTERN_LEN = 1000
MAX_PER_FILE = 100
KINDS = ("text", "regex")


@dataclass(frozen=True, slots=True)
class Compiled:
    label: str
    encoding: str
    rx: re.Pattern[bytes]


def validate(specs: Any) -> list[dict[str, Any]]:
    if type(specs) is not list or not 0 < len(specs) <= MAX_PATTERNS:
        raise ValueError(f"patterns must be a list of 1..{MAX_PATTERNS}")
    out = []
    for s in specs:
        if type(s) is not dict or set(s) - {"kind", "value", "ignore_case"} or s.get("kind") not in KINDS:
            raise ValueError("pattern must be {kind: text|regex, value, ignore_case}")
        v, ic = s.get("value"), s.get("ignore_case", False)
        if type(v) is not str or not 0 < len(v) <= MAX_PATTERN_LEN or type(ic) is not bool:
            raise ValueError(f"pattern value must be 1..{MAX_PATTERN_LEN} characters")
        out.append({"kind": s["kind"], "value": v, "ignore_case": ic})
    return out


def compile_patterns(specs: list[dict[str, Any]]) -> list[Compiled]:
    out = []
    for s in specs:
        flags = re.IGNORECASE if s["ignore_case"] else 0
        label = f"{s['kind']}:{s['value']}"
        if s["kind"] == "text":
            for enc in ("utf-8", "utf-16-le"):
                out.append(Compiled(label, enc, re.compile(re.escape(s["value"].encode(enc)), flags)))
        else:
            try:
                out.append(Compiled(label, "regex", re.compile(s["value"].encode("utf-8"), flags)))
            except re.error as exc:
                raise ValueError(f"bad regex {s['value']!r}: {exc}") from exc
    return out


def _context(buf: bytes, start: int, end: int, utf16: bool) -> str:
    raw = buf[max(0, start - CONTEXT):end + CONTEXT]
    if utf16:
        raw = raw[(max(0, start - CONTEXT) - start) % 2:]
        text = raw.decode("utf-16-le", "replace")
    else:
        text = raw.decode("utf-8", "replace")
    return "".join(c if c.isprintable() else "." for c in text)


def file_hits(fs: FileSystem, e: FileEntry, pats: list[Compiled], limit: int) -> Iterator[Artifact]:
    offset, tail, found = 0, b"", 0
    while offset < e.size and found < limit:
        data = fs.read(e.path, offset, min(CHUNK, e.size - offset))
        if not data:
            break
        buf, base = tail + data, offset - len(tail)
        for p in pats:
            for m in p.rx.finditer(buf):
                if m.end() <= len(tail) or m.end() == m.start():
                    continue  # already reported in the previous window / empty match
                found += 1
                yield Artifact(MODULE, "search_hit", e.path, e.mtime_ns, {
                    "severity": "info", "pattern": p.label, "encoding": p.encoding, "offset": base + m.start(),
                    "length": m.end() - m.start(), "context": _context(buf, m.start(), m.end(),
                                                                       p.encoding == "utf-16-le")})
                if found >= limit:
                    return
        offset += len(data)
        tail = buf[-OVERLAP:]


def search_files(fs: FileSystem, entries: Iterable[FileEntry], specs: list[dict[str, Any]],
                 errors: list[str], max_hits: int, max_size: int) -> Iterator[Artifact]:
    pats = compile_patterns(specs)
    total = 0
    for e in entries:
        if e.kind != "file" or not e.allocated or e.size == 0:
            continue
        if e.size > max_size:
            errors.append(f"{e.path}: skipped, size {e.size} exceeds {max_size}")
            continue
        try:
            for art in file_hits(fs, e, pats, min(MAX_PER_FILE, max_hits - total)):
                total += 1
                yield art
        except OSError as exc:
            errors.append(f"{e.path}: {exc}")
        if total >= max_hits:
            errors.append(f"search: limit of {max_hits} hits reached")
            return
