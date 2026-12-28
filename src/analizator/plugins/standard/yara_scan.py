# FILE: src/analizator/plugins/standard/yara_scan.py
"""YARA scanning with yara-x (T-017c).

Rules are the examiner's input: compiled in the main process (compile_rules) and handed to the
worker as serialized bytes in its per-run directory. File contents (hostile) are scanned only
inside the sandboxed worker (scan_yara). yara-python has no wheels for Python 3.15; yara-x has.
"""
import hashlib
import io
from collections.abc import Iterable, Iterator
from dataclasses import asdict, dataclass
from itertools import islice
from pathlib import Path
from types import ModuleType
from typing import Any

from analizator.contracts.protocols import FileSystem
from analizator.contracts.types import Artifact, FileEntry
from analizator.scan_activity import Activity, span

MODULE = "detect.yara"
RULES_FILE = "rules.yarc"
MAX_SIZE = 64 * 1024 * 1024
MAX_MATCHES = 20
SEVERITIES = frozenset({"info", "low", "medium", "high"})


@dataclass(slots=True)
class Coverage:
    """Actual work, not traversal/index estimates or the size of the volume."""

    files_scanned: int = 0
    bytes_scanned: int = 0
    files_skipped_empty: int = 0
    files_skipped_unallocated: int = 0
    files_skipped_size: int = 0
    files_read_error: int = 0
    files_engine_error: int = 0
    bytes_read_not_scanned: int = 0
    rule_matches: int = 0
    match_lists_truncated: int = 0

    def summary(self, limit: int = MAX_SIZE) -> dict[str, int | str]:
        return {"schema": 1, "scope": "allocated_file_bytes", "max_file_bytes": limit,
                "archive_members": "not_scanned", "unallocated_space": "not_scanned", **asdict(self)}


def validate_coverage(data: Any) -> dict[str, int | str]:
    """Check the bounded worker metadata before it becomes audit/report data."""
    expected = Coverage().summary()
    constants = {"schema", "scope", "archive_members", "unallocated_space", "max_file_bytes"}
    if (type(data) is not dict or data.keys() != expected.keys()
            or any(type(data[key]) is not type(value) or
                   (data[key] != value if key in constants else not 0 <= data[key] < 2**64)
                   for key, value in expected.items())
            or data["match_lists_truncated"] > data["rule_matches"]
            or not data["files_scanned"] <= data["bytes_scanned"] <= data["files_scanned"] * MAX_SIZE
            or (not data["files_scanned"] and data["rule_matches"])):
        raise ValueError("invalid YARA coverage")
    return dict(data)


def load_yara_x() -> ModuleType:
    try:
        import yara_x
    except ImportError as exc:
        raise RuntimeError("yara-x is not installed (pip install yara-x)") from exc
    return yara_x


def rule_files(path: str) -> list[Path]:
    p = Path(path)
    if p.is_file():
        return [p]
    if p.is_dir():
        files = sorted(f for f in p.rglob("*") if f.is_file() and f.suffix in (".yar", ".yara"))
        if files:
            return files
    raise ValueError(f"no YARA rules found at {path}")


def compile_rules(path: str) -> tuple[bytes, str, int]:
    """(serialized rules, SHA-256 of all sources, number of files). ValueError on bad rules."""
    yx = load_yara_x()
    comp, digest = yx.Compiler(), hashlib.sha256()
    files = rule_files(path)
    for f in files:
        src = f.read_text(encoding="utf-8")
        digest.update(f.name.encode() + b"\x00" + src.encode())
        try:
            comp.add_source(src, origin=str(f))
        except yx.CompileError as exc:
            raise ValueError(f"YARA compile error in {f}: {str(exc).splitlines()[0]}") from exc
    buf = io.BytesIO()
    comp.build().serialize_into(buf)
    return buf.getvalue(), digest.hexdigest(), len(files)


def severity(meta: dict[str, Any]) -> str:
    """meta.severity when valid; else YARA Forge `score` (0-100, T-042); else high."""
    sev = str(meta.get("severity", "")).lower()
    if sev in SEVERITIES:
        return sev
    score = meta.get("score")
    if type(score) is int:
        return "high" if score >= 80 else "medium" if score >= 60 else "low" if score >= 40 else "info"
    return "high"


def _match(e: FileEntry, rule: Any) -> Artifact:
    meta = {str(k)[:64]: v if isinstance(v, int | float | bool) else str(v)[:256]
            for k, v in list(rule.metadata)[:32]}
    sev = severity(meta)
    locations = ((p.identifier, m) for p in rule.patterns for m in p.matches)
    hits = [{"pattern": name, "offset": m.offset, "length": m.length}
            for name, m in islice(locations, MAX_MATCHES)]
    truncated = next(locations, None) is not None
    return Artifact(MODULE, "yara_match", e.path, e.mtime_ns,
                    {"rule": rule.identifier, "namespace": rule.namespace, "tags": list(rule.tags),
                     "meta": meta, "matches": hits, "matches_truncated": truncated,
                     "scan_range": {"offset": 0, "length": e.size, "unit": "file_bytes"}, "severity": sev})


def _read_file(fs: FileSystem, entry: FileEntry, stats: Coverage) -> bytes:
    from analizator.detect.hashlist import file_chunks

    received = 0
    errors_before = len(getattr(fs, "errors", ()))

    try:
        # Keep one growing buffer instead of retaining every read alongside the joined copy.
        # YARA-X still receives a single bytes object for whole-file matching.
        with io.BytesIO() as data:
            for chunk in file_chunks(fs, entry):
                received += len(chunk)
                if received > entry.size:
                    raise OSError("read exceeded the declared file size")
                data.write(chunk)
            if len(getattr(fs, "errors", ())) != errors_before:
                raise OSError("filesystem reported an error while reading file bytes")
            return data.getvalue()
    except OSError:
        stats.files_read_error += 1
        stats.bytes_read_not_scanned += received
        raise


def scan_yara(fs: FileSystem, entries: Iterable[FileEntry], rules: bytes, errors: list[str],
              max_size: int = MAX_SIZE, *, coverage: Coverage | None = None,
              activity: Activity | None = None, trace: Any = None) -> Iterator[Artifact]:
    yx = load_yara_x()
    scanner = yx.Scanner(yx.Rules.deserialize_from(io.BytesIO(rules)))
    stats = coverage if coverage is not None else Coverage()
    # No scanner.set_timeout(): yara-x starts a timer thread for it, and thread creation (clone)
    # kills the sandboxed worker. Runaway scans are bounded by the worker's CPU/wall limits.
    # Scan whole file bytes: 1 MiB reads are I/O chunks, not YARA matching windows.
    for e in entries:
        if e.kind != "file":
            continue
        if not e.allocated:
            stats.files_skipped_unallocated += 1
            if trace is not None:
                trace.record(e, detector="yara", state="skipped", reason="unallocated")
            continue
        if e.size == 0:
            stats.files_skipped_empty += 1
            if trace is not None:
                trace.record(e, detector="yara", state="skipped", reason="empty")
            continue
        if e.size > max_size:
            stats.files_skipped_size += 1
            errors.append(f"{e.path}: yara skipped, size {e.size} exceeds {max_size}")
            if trace is not None:
                trace.record(e, detector="yara", state="skipped", reason="size_limit")
            continue
        if trace is not None:
            trace.record(e, detector="yara", state="assigned")
        with span(activity, "yara", e.path):
            try:
                data = _read_file(fs, e, stats)
            except OSError as exc:
                errors.append(f"{e.path}: yara read error (not scanned): {exc}")
                if trace is not None:
                    trace.record(e, detector="yara", state="failed", reason="read")
                continue
            try:
                results = scanner.scan(data)
            except yx.ScanError as exc:
                stats.files_engine_error += 1
                stats.bytes_read_not_scanned += len(data)
                errors.append(f"{e.path}: yara scan error (not scanned): {exc}")
                if trace is not None:
                    trace.record(e, detector="yara", state="failed", reason="engine")
                continue
        if trace is not None:
            trace.record(e, detector="yara", state="checked")
        stats.files_scanned += 1
        stats.bytes_scanned += len(data)
        for rule in results.matching_rules:
            artifact = _match(e, rule)
            stats.rule_matches += 1
            stats.match_lists_truncated += artifact.data["matches_truncated"] is True
            yield artifact
