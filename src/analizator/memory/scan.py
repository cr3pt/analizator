# FILE: src/analizator/memory/scan.py
"""One streaming pass over physical memory (T-059b): text/regex hits, YARA matches, kernel banners and
symbol-less artifacts (T-059c: carve_strings, carve_headers).

Runs only in the worker. Chunks of a memory run overlap by OVERLAP bytes; a hit is reported by the
chunk in which it starts outside the overlap tail (or by the run's last chunk), so it is never
reported twice. Addresses are physical; file offsets point into the dump file.
"""
import heapq
import io
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any

from analizator.contracts.types import Artifact
from analizator.detect.search import Compiled, _context, compile_patterns
from analizator.memory.carve_headers import headers
from analizator.memory.carve_strings import Tally, history, suspicious, tally_strings, texts
from analizator.memory.dump import Dump

MODULE = "memory"
CHUNK = 16 << 20
OVERLAP = 4096
MAX_BANNERS = 64
MAX_YARA_OFFSETS = 20
COUNTED = frozenset({"memory_hit", "yara_match"})  # what --max-hits limits
BANNERS = (("linux", re.compile(rb"Linux version \d+\.\d+[\x20-\x7e]{10,300}")),
           ("darwin", re.compile(rb"Darwin Kernel Version \d+\.\d+[\x20-\x7e]{5,300}")),
           ("windows", re.compile(rb"Windows (?:NT )?\d+\.\d+ \(?[Bb]uild \d{4,5}[\x20-\x7e]{0,120}")))


@dataclass(slots=True)
class Options:
    patterns: list[dict[str, Any]]
    yara: bytes | None
    banners: bool
    max_hits: int
    carve: bool = False


def _new_hit(start: int, chunk_len: int, last: bool) -> bool:
    return last or start < chunk_len - OVERLAP


def _search(pats: list[Compiled], phys: int, buf: bytes, last: bool, fo: int) -> Iterator[Artifact]:
    for p in pats:
        for m in p.rx.finditer(buf):
            if m.end() == m.start() or not _new_hit(m.start(), len(buf), last):
                continue
            yield Artifact(MODULE, "memory_hit", "", None, {
                "severity": "info", "pattern": p.label, "encoding": p.encoding, "phys": phys + m.start(),
                "file_offset": fo + m.start(), "length": m.end() - m.start(),
                "context": _context(buf, m.start(), m.end(), p.encoding == "utf-16-le")})


def _banners(seen: set[bytes], phys: int, buf: bytes, last: bool, fo: int) -> Iterator[Artifact]:
    for os_name, rx in BANNERS:
        for m in rx.finditer(buf):
            text = m.group().strip()
            if text in seen or len(seen) >= MAX_BANNERS or not _new_hit(m.start(), len(buf), last):
                continue
            seen.add(text)
            yield Artifact(MODULE, "kernel_banner", "", None, {
                "severity": "info", "os": os_name, "banner": text.decode("ascii"), "phys": phys + m.start(),
                "file_offset": fo + m.start()})


def _yara(scanner: Any, phys: int, buf: bytes, last: bool, fo: int) -> Iterator[Artifact]:
    from analizator.plugins.standard.yara_scan import severity

    for rule in scanner.scan(buf).matching_rules:
        # Overlap starts form a suffix in offset order. Keep one extra to detect
        # truncation without collecting all matches or traversing patterns twice.
        locations = ((m.offset, p.identifier, m.length) for p in rule.patterns for m in p.matches)
        first = heapq.nsmallest(MAX_YARA_OFFSETS + 1, locations, key=lambda loc: loc[0])
        hits = [{"pattern": name, "phys": phys + offset, "file_offset": fo + offset, "length": length}
                for offset, name, length in first if _new_hit(offset, len(buf), last)]
        if first and not hits:
            continue  # all matches belong to the next chunk
        # A rule without string matches (condition only) is reported once per chunk.
        meta = {str(k)[:64]: v if isinstance(v, int | float | bool) else str(v)[:256]
                for k, v in list(rule.metadata)[:32]}
        yield Artifact(f"{MODULE}.yara", "yara_match", "", None, {
            "rule": rule.identifier, "namespace": rule.namespace, "tags": list(rule.tags), "meta": meta,
            "severity": severity(meta), "phys": hits[0]["phys"] if hits else phys,
            "chunk": [phys, len(buf)], "matches": hits[:MAX_YARA_OFFSETS],
            "matches_truncated": len(hits) > MAX_YARA_OFFSETS})


def _carve(tally: Tally, phys: int, buf: bytes, last: bool) -> Iterator[Artifact]:
    def is_new(at: int) -> bool:
        return _new_hit(at, len(buf), last)

    ts = texts(buf)
    tally_strings(tally, phys, ts, is_new)
    yield from suspicious(phys, ts, is_new)
    yield from history(phys, ts, is_new)
    yield from headers(phys, buf, is_new)


def _scanner(rules: bytes | None) -> Any:
    if rules is None:
        return None
    from analizator.plugins.standard.yara_scan import load_yara_x

    yx = load_yara_x()
    return yx.Scanner(yx.Rules.deserialize_from(io.BytesIO(rules)))


def scan_dump(dump: Dump, opts: Options, errors: list[str],
              progress: Callable[[int], None] | None = None, *,
              resume: dict[str, Any] | None = None, tally: Tally | None = None,
              save: Callable[[int, int, set[bytes], Tally], None] | None = None) -> Iterator[Artifact]:
    pats = compile_patterns(opts.patterns) if opts.patterns else []
    state = resume or {}
    scanner = _scanner(opts.yara)
    seen = {s.encode("ascii") for s in state.get("seen", [])}
    hits, done = state.get("hits", 0), state.get("done", 0)
    tally = tally or Tally()
    tally.dropped = state.get("dropped", 0)
    for phys, buf, last in dump.layer.chunks(CHUNK, OVERLAP, done):
        fo = dump.layer.file_offset(phys) or 0
        for art in scan_chunk(opts, pats, scanner, seen, tally, phys, buf, last, fo):
            if art.kind in COUNTED:
                hits += 1
                if hits > opts.max_hits:
                    errors.append(f"memory scan: limit of {opts.max_hits} hits reached")
                    return
            yield art
        done += len(buf) - (0 if last else OVERLAP)
        if save is not None:
            save(done, hits, seen, tally)
        if progress is not None:
            progress(done)
    yield from tally.artifacts()
    if tally.dropped:
        errors.append(f"memory scan: {tally.dropped} more unique URLs/e-mails/endpoints not kept")


def scan_chunk(opts: Options, pats: list[Compiled], scanner: Any, seen: set[bytes], tally: Tally,
               phys: int, buf: bytes, last: bool, fo: int) -> Iterator[Artifact]:
    yield from _search(pats, phys, buf, last, fo)
    if opts.banners:
        yield from _banners(seen, phys, buf, last, fo)
    if scanner is not None:
        yield from _yara(scanner, phys, buf, last, fo)
    if opts.carve:
        yield from _carve(tally, phys, buf, last)
