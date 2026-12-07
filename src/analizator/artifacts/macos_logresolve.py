# FILE: src/analizator/artifacts/macos_logresolve.py
"""Resolve Unified Log format strings and render messages (T-016d2).

Lookup rules per formatter follow mandiant/macos-UnifiedLogs (Apache-2.0) src/resolve.rs:
- shared_cache / large_shared_cache: dsc of the process (catalog dsc UUID), offset widened by
  the large-offset fields; main_exe: uuidtext of the process main UUID; absolute: uuidtext of
  the image whose load range holds (alt_index << 32 | pc_id); uuid_relative: uuidtext named by
  the entry. A reference with the MSB set is dynamic and formats as "%s".
Files are fetched lazily through a loader (relative path -> bytes or None) and cached.
"""
import struct
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass

from analizator.artifacts.macos_firehose import FormatRef
from analizator.artifacts.macos_logformat import format_message
from analizator.artifacts.macos_tracev3 import Event
from analizator.artifacts.macos_uuidtext import Dsc, UuidText

DYNAMIC = 0x8000_0000
Loader = Callable[[str], bytes | None]


@dataclass(frozen=True, slots=True)
class Resolved:
    message: str | None  # None when the format string is unavailable
    format_string: str | None
    library: str | None
    process: str | None


def uuidtext_path(u: str) -> str:
    h = u.replace("-", "").upper()
    return f"{h[:2]}/{h[2:]}"


def dsc_path(u: str) -> str:
    return "dsc/" + u.replace("-", "").upper()


class Strings:
    """Cache of parsed uuidtext/dsc files (bounded LRU; misses are cached too)."""

    def __init__(self, loader: Loader, max_files: int = 256) -> None:
        self._load, self._max = loader, max_files
        self._cache: OrderedDict[str, UuidText | Dsc | None] = OrderedDict()
        self.errors: list[str] = []

    def _get(self, path: str, kind: type[UuidText] | type[Dsc]) -> UuidText | Dsc | None:
        if path in self._cache:
            self._cache.move_to_end(path)
            return self._cache[path]
        obj: UuidText | Dsc | None = None
        data = self._load(path)
        if data is not None:
            try:
                obj = kind(data)
            except (ValueError, IndexError, struct.error) as exc:
                self.errors.append(f"{path}: {exc}")
        self._cache[path] = obj
        if len(self._cache) > self._max:
            self._cache.popitem(last=False)
        return obj

    def uuidtext(self, u: str | None) -> UuidText | None:
        obj = self._get(uuidtext_path(u), UuidText) if u else None
        return obj if isinstance(obj, UuidText) else None

    def dsc(self, u: str | None) -> Dsc | None:
        obj = self._get(dsc_path(u), Dsc) if u else None
        return obj if isinstance(obj, Dsc) else None


def shared_cache_offset(f: FormatRef) -> int:
    if f.large_offset == 0:
        return f.offset
    if f.large_offset in (1, 2) and f.large_offset > f.large_shared_cache:
        return 0x8000_0000 * f.large_offset + f.offset
    if f.large_shared_cache:
        return (1 << 32) * (f.large_shared_cache // 2) + f.offset
    return (1 << 32) * f.large_offset + f.offset


def resolve(ev: Event, strings: Strings) -> Resolved:
    f = ev.fmt
    main = strings.uuidtext(ev.process_uuid)
    process = main.image_path if main else None
    dynamic = bool(f.offset & DYNAMIC)
    fmt: str | None = None
    library: str | None = None
    if f.formatter in ("shared_cache", "large_shared_cache"):
        dsc = strings.dsc(ev.dsc_uuid)
        hit = dsc.format_string(shared_cache_offset(f)) if dsc and not dynamic else None
        if hit:
            fmt, library = hit.format_string, hit.library_path
        elif dsc:
            fb = dsc.fallback_library()
            fmt, library = ("%s" if dynamic else None), (fb[0] if fb else None)
    else:
        if f.formatter == "absolute":
            addr = (f.alt_index << 32) | f.pc_id
            img = next((u for u, load, size in ev.images if load <= addr <= load + size), None)
            src = strings.uuidtext(img)
            dynamic = dynamic or f.offset == addr
        elif f.formatter == "uuid_relative":
            src = strings.uuidtext(f.uuid_relative)
        else:
            src = main
        if src:
            library = src.image_path
            fmt = "%s" if dynamic else src.format_string(f.offset)
    msg = format_message(fmt, ev.args) if fmt is not None else None
    return Resolved(msg, fmt, library, process)
