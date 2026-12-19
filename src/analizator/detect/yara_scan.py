# FILE: src/analizator/detect/yara_scan.py
"""YARA scanning with yara-x (T-017c).

Rules are the examiner's input: compiled in the main process (compile_rules) and handed to the
worker as serialized bytes in its per-run directory. File contents (hostile) are scanned only
inside the sandboxed worker (scan_yara). yara-python has no wheels for Python 3.15; yara-x has.
"""
import hashlib
import io
from collections.abc import Iterable, Iterator
from itertools import islice
from pathlib import Path
from types import ModuleType
from typing import Any

from analizator.contracts.protocols import FileSystem
from analizator.contracts.types import Artifact, FileEntry

MODULE = "detect.yara"
RULES_FILE = "rules.yarc"
MAX_SIZE = 64 * 1024 * 1024
MAX_MATCHES = 20
SEVERITIES = frozenset({"info", "low", "medium", "high"})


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
                     "severity": sev})


def scan_yara(fs: FileSystem, entries: Iterable[FileEntry], rules: bytes, errors: list[str],
              max_size: int = MAX_SIZE) -> Iterator[Artifact]:
    from analizator.detect.hashlist import file_chunks

    yx = load_yara_x()
    scanner = yx.Scanner(yx.Rules.deserialize_from(io.BytesIO(rules)))
    # No scanner.set_timeout(): yara-x starts a timer thread for it, and thread creation (clone)
    # kills the sandboxed worker. Runaway scans are bounded by the worker's CPU/wall limits.
    for e in entries:
        if e.kind != "file" or e.size == 0 or not e.allocated:
            continue
        if e.size > max_size:
            errors.append(f"{e.path}: yara skipped, size {e.size} exceeds {max_size}")
            continue
        try:
            data = b"".join(file_chunks(fs, e))
            results = scanner.scan(data)
        except (OSError, yx.ScanError) as exc:
            errors.append(f"{e.path}: yara: {exc}")
            continue
        for rule in results.matching_rules:
            yield _match(e, rule)
