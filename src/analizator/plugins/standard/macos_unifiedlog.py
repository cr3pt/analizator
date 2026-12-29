# FILE: src/analizator/plugins/standard/macos_unifiedlog.py
"""Unified Logs detector (T-016d3): tracev3 events with messages as "log_event" artifacts.

Finds <prefix>/var/db/diagnostics/<store>/*.tracev3 (format strings in <prefix>/var/db/uuidtext,
clock in diagnostics/timesync) and <name>.logarchive/<store>/*.tracev3 (strings and timesync
inside the archive). Clock maps stream to a lookup index; tracev3 and format-string buffers
retain explicit size guards because their parsers work on whole byte buffers.
"""
import re
import struct
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from typing import TYPE_CHECKING

from analizator.artifacts import macos_timesync
from analizator.artifacts.lz4block import LZ4Error
from analizator.artifacts.macos_firehose import Arg
from analizator.artifacts.macos_logresolve import Strings, resolve
from analizator.artifacts.macos_tracev3 import iter_chunk_events, read_chunks
from analizator.contracts.types import Artifact, FileEntry
from analizator.detect.hashlist import file_chunks

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MODULE = "macos.unifiedlog"
MAX_STRINGS_FILE = 192 << 20
MAX_TEXT = 4000
_DIAG = re.compile(r"^(?P<root>.*)/var/db/diagnostics/(?P<store>[^/]+)/[^/]+\.tracev3$")
_ARCHIVE = re.compile(r"^(?P<root>.*\.logarchive)/(?P<store>[^/]+)/[^/]+\.tracev3$")
_TIMESYNC = re.compile(r"^(?P<root>.*?)(?:/var/db/diagnostics)?/timesync/[^/]+\.timesync$")


def _roots(path: str) -> tuple[str, str, str] | None:
    """(store, uuidtext root, timesync key) of a tracev3 path."""
    if m := _ARCHIVE.match(path):
        return m["store"], m["root"], m["root"]
    if m := _DIAG.match(path):
        return m["store"], m["root"] + "/var/db/uuidtext", m["root"]
    return None


def _reader(fs: FileSystem, root: str, errors: list[str] | None) -> Callable[[str], bytes | None]:
    def load(rel: str) -> bytes | None:
        path = f"{root}/{rel}"
        try:
            st = fs.stat(path)
            if st.kind != "file":
                raise OSError("format strings are not a regular file")
            if st.size > MAX_STRINGS_FILE:
                raise OSError(f"format strings exceed the {MAX_STRINGS_FILE} byte buffer limit")
            raw = fs.read(path, 0, st.size)
            if len(raw) != st.size:
                raise OSError(f"short format-string read: {len(raw)} of {st.size} bytes")
            return raw
        except FileNotFoundError:
            return None  # optional format files may legitimately be absent
        except OSError as exc:
            if errors is not None:
                errors.append(f"{path}: {exc}")
            return None
    return load


def _arg(v: Arg) -> str | int | None:
    if isinstance(v, bytes):
        return v[:256].hex()
    if isinstance(v, str):
        return v[:MAX_TEXT]
    return v


def scan_unifiedlog(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str] | None = None,
                    max_events: int | None = None) -> Iterator[Artifact]:
    logs: list[FileEntry] = []
    clocks: dict[str, list[dict[str, macos_timesync.Boot]]] = {}
    for e in entries:
        if e.kind != "file" or not e.allocated:
            continue
        if e.path.endswith(".tracev3") and _roots(e.path):
            logs.append(e)
        elif m := _TIMESYNC.match(e.path):
            warnings: list[str] = []
            try:
                boots = macos_timesync.parse_chunks(file_chunks(fs, e), warnings)
                clocks.setdefault(m["root"], []).append(boots)
            except OSError as exc:
                warnings.append(str(exc))
            if errors is not None:
                errors.extend(f"{e.path}: {warning}" for warning in warnings)
    boot_maps = {root: macos_timesync.merge(parts) for root, parts in clocks.items()}
    left = max_events
    strings: dict[str, Strings] = {}
    for e in sorted(logs, key=lambda x: x.path):
        store, text_root, clock_key = _roots(e.path)  # type: ignore[misc]
        s = strings.setdefault(text_root, Strings(_reader(fs, text_root, errors), max_files=64))
        boots = boot_maps.get(clock_key, {})
        for art in _file(fs, e, store, s, boots, left, errors):
            if left is not None:
                left -= 1
            yield art
        if left is not None and left <= 0:
            if errors is not None:
                errors.append(f"unified logs: limit of {max_events} events reached at {e.path}")
            return


def _file(fs: FileSystem, e: FileEntry, store: str, s: Strings, boots: dict[str, macos_timesync.Boot],
          left: int | None, errors: list[str] | None) -> Iterator[Artifact]:
    stats: Counter[str] = Counter()
    try:
        warnings: list[str] = []
        chunks = read_chunks(lambda off, n: fs.read(e.path, off, n), e.size, warnings)
        for ev in iter_chunk_events(chunks, boots, stats):
            if left is not None:
                if left <= 0:
                    break
                left -= 1
            r = resolve(ev, s)
            d: dict[str, object] = {
                "severity": "info", "store": store, "level": ev.level, "record": ev.record, "pid": ev.pid,
                "euid": ev.euid, "thread": ev.thread, "subsystem": ev.subsystem, "category": ev.category,
                "process": r.process, "library": r.library, "process_uuid": ev.process_uuid,
                "message": r.message[:MAX_TEXT] if r.message is not None else None}
            if r.message is not None and len(r.message) > MAX_TEXT:
                d["message_truncated"] = True
            if r.message is None:
                d["format_ref"] = f"{ev.fmt.formatter}:{ev.fmt.offset:#x}"
                d["args"] = [_arg(a) for a in ev.args]
            yield Artifact(MODULE, "log_event", e.path, ev.time_ns, d)
    except (OSError, ValueError, LZ4Error, struct.error) as exc:
        if errors is not None:
            errors.append(f"{e.path}: {exc}")
    if errors is not None:
        errors.extend(f"{e.path}: {warning}" for warning in warnings)
    bad = {k: v for k, v in stats.items() if k.startswith(("bad_", "lz4", "error"))}
    if bad and errors is not None:
        errors.append(f"{e.path}: damaged chunks {dict(sorted(bad.items())[:5])}")
    errors_from_strings = s.errors
    if errors is not None and errors_from_strings:
        errors.extend(errors_from_strings[:20])
        errors_from_strings.clear()
