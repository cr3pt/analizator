# FILE: src/analizator/plugins/standard/clamav_scan.py
"""ClamAV detector (T-046a): file contents scanned with the libclamav inside the worker.

Config (from the parent, validated here): {"lib": libclamav path, "db": signature directory,
"max_size": bytes, "certs": ClamAV CA directory or absent}. Both directories are added to the worker sandbox's read list by the parent;
the worker reads the evidence only through the filesystem abstraction (IPC), as for YARA.
"""
import os
from collections.abc import Callable, Iterable, Iterator
from hashlib import sha256
from typing import Any

from analizator.contracts.protocols import FileSystem
from analizator.contracts.types import Artifact, FileEntry
from analizator.scan_activity import Activity, span

MODULE = "detect.clamav"
MAX_SIZE = 100 * 1024 * 1024  # clamscan's default --max-filesize
MAX_SIZE_CAP = 1 << 30
# Bounds for what ClamAV unpacks from one file (archives, documents): its own defaults, explicit.
ENGINE_LIMITS = {"max_filesize": MAX_SIZE, "max_scansize": 400 << 20, "max_recursion": 17,
                 "max_files": 10_000, "max_scantime": 120_000}
TEMP_BYTES = 4 << 30  # RLIMIT_FSIZE for the worker: ClamAV unpacks into a private RAM directory
CONFIG_KEYS = frozenset({"lib", "db", "max_size", "certs"})


def validate(cfg: Any) -> dict[str, Any]:
    if not isinstance(cfg, dict) or set(cfg) - CONFIG_KEYS or not {"lib", "db"} <= set(cfg):
        raise ValueError("clamav config must be {lib, db[, max_size, certs]}")
    if any(type(cfg[k]) is not str or not os.path.isabs(cfg[k]) for k in ("lib", "db")):
        raise ValueError("clamav lib and db must be absolute paths")
    if cfg.get("certs") is not None and (type(cfg["certs"]) is not str or not os.path.isabs(cfg["certs"])):
        raise ValueError("clamav certs must be an absolute path")
    size = cfg.get("max_size", MAX_SIZE)
    if type(size) is not int or not 0 < size <= MAX_SIZE_CAP:
        raise ValueError(f"clamav max_size must be 1..{MAX_SIZE_CAP}")
    return {**cfg, "max_size": size}


def read_dirs(cfg: dict[str, Any]) -> tuple[str, ...]:
    """What the worker sandbox must let libclamav read: signatures, the library (+ deps), CA certs."""
    from analizator.detect.clamav_lib import library_dirs

    return tuple(dict.fromkeys((cfg["db"], *library_dirs(cfg["lib"]), *([cfg["certs"]] if cfg.get("certs") else []))))


def severity(signature: str) -> str:
    """Heuristics.* and PUA.* are leads, not verdicts; .UNOFFICIAL = the examiner's own signatures."""
    head = signature.split(".", 1)[0]
    if head == "Heuristics":
        return "medium"
    if head == "PUA":
        return "low"
    return "high"


def scan_clamav(fs: FileSystem, entries: Iterable[FileEntry], cfg: dict[str, Any], errors: list[str],
                tmpdir: str, *, activity: Activity | None = None, trace: Any = None,
                cached_sha256: Callable[[FileEntry], str | None] | None = None) -> Iterator[Artifact]:
    from analizator.detect.clamav_lib import Engine
    from analizator.detect.hashlist import file_chunks

    cfg = validate(cfg)
    limits = {**ENGINE_LIMITS, "max_filesize": cfg["max_size"]}
    engine = Engine(cfg["lib"], cfg["db"], tmpdir, limits, cfg.get("certs"))
    info = {"engine": engine.version, "signatures": engine.signatures}
    try:
        for e in entries:
            if e.kind != "file":
                continue
            if not e.allocated or not e.size:
                if trace is not None:
                    trace.record(e, detector="clamav", state="skipped", reason="unallocated" if not e.allocated else "empty")
                continue
            if e.size > cfg["max_size"]:
                errors.append(f"{e.path}: clamav skipped, size {e.size} exceeds {cfg['max_size']}")
                if trace is not None:
                    trace.record(e, detector="clamav", state="skipped", reason="size_limit")
                continue
            if trace is not None:
                trace.record(e, detector="clamav", state="assigned")
            try:
                with span(activity, "clamav", e.path):
                    data = b"".join(file_chunks(fs, e))
                    if len(data) != e.size:
                        raise OSError("incomplete input; not handed to ClamAV")
                    name = engine.scan(data, e.path.rsplit("/", 1)[-1])
            except (OSError, ValueError) as exc:
                errors.append(f"{e.path}: clamav: {exc}")
                if trace is not None:
                    trace.record(e, detector="clamav", state="failed", reason="input_or_engine")
                continue
            if trace is not None:
                if name is not None and name.startswith("Heuristics.Limits.Exceeded"):
                    trace.record(e, detector="clamav", state="failed", reason="engine_limit")
                else:
                    # Indicates the top-level engine call returned, not coverage of archive children.
                    trace.record(e, detector="clamav", state="checked", reason="engine_returned")
            if name is not None:
                digest = cached_sha256(e) if cached_sha256 is not None else None
                if digest is None:
                    digest = sha256(data).hexdigest()
                yield Artifact(MODULE, "clamav_match", e.path, e.mtime_ns,
                               {"signature": name, "severity": severity(name), "size": e.size, "sha256": digest, **info})
    finally:
        engine.close()
