# FILE: src/analizator/worker/tasks/fs_scan.py
"""Detector dispatch of the fs task's `scan` op (split from fs.py): artifact detectors, YARA, ClamAV."""
import mmap
import os
from collections.abc import Callable, Container, Iterator
from typing import Any

from analizator.contracts.types import Artifact, FileEntry
from analizator.plugins.registry import BUILTINS, BY_NAME, simple_entrypoints, tail_detectors
from analizator.scan_activity import Activity
from analizator.scan_priority import (
    FEED_ENGINES,
    FILE,
    FILE_ENGINES,
    KEY_BYTES,
    MEMORY_KEYS,
    select,
    stage,
    unpack,
)
from analizator.worker.tasks.scan_index import MAX_INDEX, ScanIndex, signature_entries


def _worker_rules() -> bytes:
    from analizator.plugins.standard.yara_scan import RULES_FILE
    from analizator.worker.bootstrap import TMP_ENV

    with open(os.path.join(os.environ[TMP_ENV], RULES_FILE), "rb") as fh:
        return fh.read()


# Compatibility view also used to substitute fixtures in worker tests.
SIMPLE = simple_entrypoints()
NO_RECURSIVE_COUNT = frozenset(spec.id for spec in BUILTINS if spec.fixed_paths)


def scan_steps(dets: list[str], phase: str | None = None) -> list[str]:
    """One name per walk of the scan, in scan order (a detector with two functions walks twice)."""
    steps = [stage(name, phase) for name, (_, funcs) in SIMPLE.items() if name in dets for _ in funcs]
    return steps + [stage(spec.id, phase) for spec in tail_detectors(dets)]


def scan_artifacts(fs: Any, p: dict[str, Any], errors: list[str],
                   rules: bytes | None = None, tracker: Any = None, *,
                   priority_data: bytes | mmap.mmap | None = None,
                   selected: Iterator[FileEntry] | None = None,
                   feed_entries: Callable[[Callable[[], None]], Iterator[FileEntry]] | None = None,
                   activity: Activity | None = None,
                   catalog_entries: Callable[[], Iterator[FileEntry]] | None = None,
                   trace: Any = None,
                   cached_sha256: Callable[[FileEntry], str | None] | None = None) -> Iterator[Artifact]:
    """Report each detector walk; only full scans pre-count for their ETA."""
    import importlib

    from analizator.server_coverage import TEXT_SERVER_STAGES, observe
    from analizator.worker.tasks.fs_progress import NoTracker
    from analizator.worker.tasks.scan_index import candidate

    dets = p["detectors"]
    t = tracker or NoTracker()
    phase = p.get("priority_phase")
    keys: Container[bytes] = set()
    if phase is not None:
        if priority_data is None:
            from analizator.worker.bootstrap import TMP_ENV

            with open(os.path.join(os.environ[TMP_ENV], FILE), "rb") as stream:
                size = os.fstat(stream.fileno()).st_size
                if size > MEMORY_KEYS * KEY_BYTES:
                    # Read-only, worker-private snapshot. Mapping lifetime follows the scan iterator.
                    priority_data = mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ)
                else:
                    priority_data = stream.read(size)
        keys = unpack(priority_data)
    steps = scan_steps(dets, phase)
    inventory_done = False

    def inventory() -> Iterator[FileEntry]:
        nonlocal inventory_done
        for entry in fs.walk():
            if trace is not None and not inventory_done:
                trace.record(entry)
            yield entry
        inventory_done = True

    index = ScanIndex(fs, p.get("index_bytes", MAX_INDEX) if len(steps) > 1 or tracker else 0,
                      catalog_entries or (inventory if trace is not None else None))
    count_first = (phase is None and selected is None and feed_entries is None
                   and catalog_entries is None and not p.get("scan_no_precount") and not NO_RECURSIVE_COUNT.issuperset(dets))
    t.plan(index, steps, count_first=count_first)

    def content_entries(coverage: Any = None, *, prioritize: bool = True) -> Iterator[FileEntry]:
        if feed_entries is not None:
            reported, reported_fs = 0, 0

            def acknowledge() -> None:
                nonlocal reported, reported_fs
                fs_errors = getattr(fs, "errors", [])
                warnings = list(dict.fromkeys([*errors[reported:], *fs_errors[reported_fs:]]))
                reported, reported_fs = len(errors), len(fs_errors)
                if tracker is not None:
                    # A batch acknowledgement can advance the parent cursor.
                    if trace is not None:
                        trace.flush()
                    metadata = {"yara_coverage": coverage.summary()} if coverage is not None else {}
                    tracker.emit({"phase": "file_batch", **metadata,
                                  "warnings": [str(e)[:512] for e in warnings[:100]],
                                  "overflow": len(warnings) > 100 or any(len(str(e)) > 512 for e in warnings)})

            return t.walk(feed_entries(acknowledge))
        entries = selected if selected is not None else index.walk()
        return t.walk(select(entries, keys, phase) if prioritize and phase is not None else entries)

    def save(count: int, digest: str) -> None:
        assert tracker is not None
        if trace is not None:
            trace.flush()
        tracker.emit({"phase": "signature_cursor", "cursor": [count, digest],
                      "warnings": [str(e)[:512] for e in errors[:100]]})

    def resumable(entries: Iterator[FileEntry], name: str, coverage: Any = None) -> Iterator[FileEntry]:
        if tracker is None or selected is not None or feed_entries is not None:
            return entries
        step = stage(name, phase)
        resume = p.get("file_resume")
        mark = resume["cursor"] if resume and resume["name"] == step else None

        def save_file(count: int, digest: str) -> None:
            warnings = dict.fromkeys([*errors, *getattr(fs, "errors", [])])
            if len(warnings) > 100 or any(len(str(e)) > 512 for e in warnings):
                # Do not silently drop warnings when replay can still reproduce them.
                return
            if trace is not None:
                trace.flush()
            metadata = {"yara_coverage": coverage.summary()} if coverage is not None else {}
            tracker.emit({"phase": "file_cursor", "name": step, "cursor": [count, digest],
                          "warnings": list(warnings), **metadata})

        include = (lambda e: True) if p.get("scan_typed_routes") else candidate(name)
        return signature_entries((entry for entry in entries if include(entry)), mark, save_file)

    def complete(name: str, **metadata: Any) -> None:
        if trace is not None:
            trace.flush()
        # A detector can emit results after exhausting its walk. Only its return is a boundary.
        if tracker is not None:
            warnings = dict.fromkeys([*errors, *getattr(fs, "errors", [])])
            tracker.emit({"phase": "complete", "name": stage(name, phase),
                          "warnings": [str(e)[:512] for e in list(warnings)[:100]], **metadata})

    for name, (module, funcs) in SIMPLE.items():
        if name in dets:
            mod = None
            for fn in funcs:
                # Report the active detector before its first import. A native
                # dependency can terminate the process before any file is read.
                if (name == "tcc" and selected is None and feed_entries is None
                        and (p.get("file_resume") or {}).get("name") != "tcc" and index.entries is None):
                    from analizator.plugins.standard.macos_tcc import candidate_entries

                    candidates = candidate_entries(fs, index.walk)
                    entries = t.walk(select(candidates, keys, phase) if phase is not None else candidates)
                else:
                    entries = (content_entries(prioritize=name in FILE_ENGINES)
                               if name in FEED_ENGINES or (phase is not None and name in FILE_ENGINES)
                               else t.walk(index.walk()))
                if mod is None:
                    mod = importlib.import_module(module)
                if name == "signatures" and p.get("cursor") is not None:
                    entries = signature_entries(entries, p["cursor"], save)
                elif name in FEED_ENGINES:
                    entries = resumable(entries, name)
                spec = BY_NAME.get(name)
                options = {"activity": activity} if activity is not None and spec is not None and spec.activity else {}
                if name == "signatures" and (routes := p.get("scan_header_routes")):
                    options.update(minidumps="minidump" in routes, evtx="evtx" in routes)
                parse = getattr(mod, fn)
                if trace is not None and name in TEXT_SERVER_STAGES:
                    yield from observe(entries, detector=name, include=candidate(name),
                                       scan=lambda files, parse=parse, options=options: parse(fs, files, errors, **options),
                                       errors=errors, fs=fs, trace=trace)
                    continue
                if name == "launchd" and cached_sha256 is not None:
                    options["cached_sha256"] = cached_sha256
                if name == "deep_formats":
                    options["covered"] = frozenset(p.get("deep_covered", ()))
                if trace is not None:
                    if name in ("signatures", "browsers", "evtx", "minidump", "mysql", "ransomware"):
                        options["trace"] = trace
                    elif feed_entries is not None:
                        def audited(source: Iterator[FileEntry], detector: str = name) -> Iterator[FileEntry]:
                            for entry in source:
                                trace.record(entry, detector=detector, state="assigned")
                                yield entry

                        entries = audited(entries)
                if name in ("evtx", "browsers", "mysql") and p.get("scan_typed_routes"):
                    options["classified"] = True
                yield from parse(fs, entries, errors, **options)
            complete(name)
    for spec in tail_detectors(dets):
        mod = importlib.import_module(spec.parser_module)
        parse = getattr(mod, spec.entrypoints[0])
        if spec.strategy == "shell":
            yield from parse(fs, content_entries(), errors, "shellhistory" in dets, "cron" in dets)
            complete(spec.id)
        elif spec.strategy == "trash":
            yield from parse(fs, t.walk(index.walk()), errors)
            complete(spec.id)
        elif spec.strategy == "clamav":
            from analizator.worker.bootstrap import TMP_ENV

            tmp = os.environ.get(TMP_ENV)
            if not tmp:
                raise RuntimeError("ClamAV requires an isolated worker with a RAM workspace")
            yield from parse(fs, resumable(content_entries(), spec.id), p["clamav"], errors, tmp,
                             **({"activity": activity} if activity is not None else {}),
                             **({"trace": trace} if trace is not None else {}),
                             **({"cached_sha256": cached_sha256} if cached_sha256 is not None else {}))
            complete(spec.id)
        elif spec.strategy == "yara":
            coverage = mod.Coverage()
            yield from parse(fs, resumable(content_entries(coverage), spec.id, coverage),
                             rules if rules is not None else _worker_rules(), errors,
                             coverage=coverage, **({"activity": activity} if activity is not None else {}),
                             **({"trace": trace} if trace is not None else {}))
            complete(spec.id, yara_coverage=coverage.summary())


def validate_clamav(cfg: Any, wanted: bool) -> dict[str, Any] | None:
    """The clamav detector needs its config; the config without the detector is an error."""
    if cfg is None and not wanted:
        return None
    if not wanted or cfg is None:
        raise ValueError("clamav detector and clamav config go together")
    from analizator.plugins.standard.clamav_scan import validate

    return validate(cfg)
