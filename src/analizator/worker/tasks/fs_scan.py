# FILE: src/analizator/worker/tasks/fs_scan.py
"""Detector dispatch of the fs task's `scan` op (split from fs.py): artifact detectors, YARA, ClamAV."""
import os
from collections.abc import Callable, Iterator
from typing import Any

from analizator.contracts.types import Artifact, FileEntry
from analizator.scan_activity import Activity
from analizator.scan_priority import (
    FEED_ENGINES,
    FILE,
    FILE_ENGINES,
    KEY_BYTES,
    MAX_KEYS,
    select,
    stage,
    unpack,
)
from analizator.worker.tasks.scan_index import MAX_INDEX, ScanIndex, signature_entries


def _worker_rules() -> bytes:
    from analizator.detect.yara_scan import RULES_FILE
    from analizator.worker.bootstrap import TMP_ENV

    with open(os.path.join(os.environ[TMP_ENV], RULES_FILE), "rb") as fh:
        return fh.read()


# detector -> (module, functions called as fn(fs, fs.walk(), errors)); order = scan order
SIMPLE: dict[str, tuple[str, tuple[str, ...]]] = {
    "signatures": ("analizator.detect.signatures", ("scan_signatures",)),
    "launchd": ("analizator.detect.persistence_launchd", ("scan_launchd",)),
    "quarantine": ("analizator.artifacts.macos_quarantine", ("scan_events_db", "scan_xattrs")),
    "tcc": ("analizator.artifacts.macos_tcc", ("scan_tcc",)),
    "dsstore": ("analizator.artifacts.macos_dsstore", ("scan_dsstore",)),
    "macho": ("analizator.detect.macho_scan", ("scan_macho",)),
    "profiles": ("analizator.artifacts.macos_profiles", ("scan_profiles",)),
    "btm": ("analizator.artifacts.macos_btm", ("scan_btm",)),
    "system": ("analizator.artifacts.macos_system", ("scan_system",)),
    "fsevents": ("analizator.artifacts.macos_fsevents", ("scan_fsevents",)),
    "knowledgec": ("analizator.artifacts.macos_knowledgec", ("scan_knowledgec",)),
    "biome": ("analizator.artifacts.macos_biome", ("scan_biome",)),
    "unifiedlog": ("analizator.artifacts.macos_unifiedlog", ("scan_unifiedlog",)),
    "browsers": ("analizator.artifacts.browsers", ("scan_browsers",)),
    "messages": ("analizator.artifacts.macos_messages", ("scan_messages",)),
    "notes": ("analizator.artifacts.macos_notes", ("scan_notes",)),
    "keychain": ("analizator.artifacts.macos_keychain", ("scan_keychain",)),
    "spotlight": ("analizator.artifacts.macos_spotlight", ("scan_spotlight",)),
    "authlog": ("analizator.artifacts.unix_auth", ("scan_authlog",)),
    "journal": ("analizator.artifacts.linux_journal", ("scan_journal",)),
    "mft": ("analizator.artifacts.ntfs_mft", ("scan_mft",)),
    "usnjrnl": ("analizator.artifacts.ntfs_usn", ("scan_usnjrnl",)),
    "logfile": ("analizator.artifacts.ntfs_logfile", ("scan_logfile",)),
    "recyclebin": ("analizator.artifacts.windows_recyclebin", ("scan_recyclebin",)),
    "pagefile": ("analizator.artifacts.windows_pagefile", ("scan_pagefile",)),
    "ntfsindex": ("analizator.artifacts.ntfs_indexes", ("scan_ntfsindex",)),
    "webstorage": ("analizator.artifacts.chromium_webstorage", ("scan_webstorage",)),
    "mail": ("analizator.artifacts.mail_stores", ("scan_mail",)),
    "apfsmeta": ("analizator.artifacts.macos_apfsmeta", ("scan_apfsmeta",)),
    "winactivity": ("analizator.artifacts.windows_activity", ("scan_activity",)),
    "evtx": ("analizator.artifacts.windows_evtx", ("scan_evtx",)),
    "syslog": ("analizator.artifacts.unix_syslog", ("scan_syslog",)),
    "logins": ("analizator.artifacts.unix_logins", ("scan_logins",)),
    "packages": ("analizator.artifacts.unix_packages", ("scan_packages",)),
    "minidump": ("analizator.artifacts.windows_minidump", ("scan_minidump",)),
    "mysql": ("analizator.artifacts.mysql", ("scan_mysql",)),
    "ransomware": ("analizator.detect.ransomware", ("scan_ransomware",)),
    "binids": ("analizator.artifacts.binary_ids", ("scan_binids",)),
}


# Fixed-path analyzers do not consume the recursive listing at all.
NO_RECURSIVE_COUNT = frozenset({"tcc", "mft", "usnjrnl", "logfile", "pagefile", "ntfsindex"})


def scan_steps(dets: list[str], phase: str | None = None) -> list[str]:
    """One name per walk of the scan, in scan order (a detector with two functions walks twice)."""
    steps = [stage(name, phase) for name, (_, funcs) in SIMPLE.items() if name in dets for _ in funcs]
    if "shellhistory" in dets or "cron" in dets:
        steps.append("shellhistory" if "shellhistory" in dets else "cron")
    return steps + [stage(d, phase) for d in ("trash", "clamav", "yara") if d in dets]


def scan_artifacts(fs: Any, p: dict[str, Any], errors: list[str],
                   rules: bytes | None = None, tracker: Any = None, *,
                   priority_data: bytes | None = None,
                   selected: Iterator[FileEntry] | None = None,
                   feed_entries: Callable[[Callable[[], None]], Iterator[FileEntry]] | None = None,
                   activity: Activity | None = None) -> Iterator[Artifact]:
    """Report each detector walk; only full scans pre-count for their ETA."""
    import importlib

    from analizator.worker.tasks.fs_progress import NoTracker

    dets = p["detectors"]
    t = tracker or NoTracker()
    phase = p.get("priority_phase")
    keys: set[bytes] = set()
    if phase is not None:
        if priority_data is None:
            from analizator.worker.bootstrap import TMP_ENV

            with open(os.path.join(os.environ[TMP_ENV], FILE), "rb") as stream:
                priority_data = stream.read(MAX_KEYS * KEY_BYTES + 1)
        keys = unpack(priority_data)
    steps = scan_steps(dets, phase)
    index = ScanIndex(fs, p.get("index_bytes", MAX_INDEX) if len(steps) > 1 or tracker else 0)
    count_first = (phase is None and selected is None and feed_entries is None
                   and not p.get("scan_no_precount") and not NO_RECURSIVE_COUNT.issuperset(dets))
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
                    metadata = {"yara_coverage": coverage.summary()} if coverage is not None else {}
                    tracker.emit({"phase": "file_batch", **metadata,
                                  "warnings": [str(e)[:512] for e in warnings[:100]],
                                  "overflow": len(warnings) > 100 or any(len(str(e)) > 512 for e in warnings)})

            return t.walk(feed_entries(acknowledge))
        entries = selected if selected is not None else index.walk()
        return t.walk(select(entries, keys, phase) if prioritize and phase is not None else entries)

    def save(count: int, digest: str) -> None:
        assert tracker is not None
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
            metadata = {"yara_coverage": coverage.summary()} if coverage is not None else {}
            tracker.emit({"phase": "file_cursor", "name": step, "cursor": [count, digest],
                          "warnings": list(warnings), **metadata})

        from analizator.worker.tasks.scan_index import candidate

        include = candidate(name)
        return signature_entries((entry for entry in entries if include(entry)), mark, save_file)

    def complete(name: str, **metadata: Any) -> None:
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
                    from analizator.artifacts.macos_tcc import candidate_entries

                    entries = t.walk(candidate_entries(fs, index.walk))
                else:
                    entries = (content_entries(prioritize=name in FILE_ENGINES)
                               if name in FEED_ENGINES else t.walk(index.walk()))
                if mod is None:
                    mod = importlib.import_module(module)
                if name == "signatures" and p.get("cursor") is not None:
                    entries = signature_entries(entries, p["cursor"], save)
                elif name in FEED_ENGINES:
                    entries = resumable(entries, name)
                options = {"activity": activity} if activity is not None and name in ("signatures", "macho", "binids") else {}
                yield from getattr(mod, fn)(fs, entries, errors, **options)
            complete(name)
    if "shellhistory" in dets or "cron" in dets:
        from analizator.artifacts.unix_shell import scan_shell

        yield from scan_shell(fs, t.walk(index.walk()), errors, "shellhistory" in dets, "cron" in dets)
        complete("shellhistory" if "shellhistory" in dets else "cron")
    if "trash" in dets:
        from analizator.artifacts.macos_trash import scan_trash

        yield from scan_trash(fs, t.walk(index.walk()), errors)
        complete("trash")
    if "clamav" in dets:
        from analizator.detect.clamav_scan import scan_clamav
        from analizator.worker.bootstrap import TMP_ENV

        tmp = os.environ.get(TMP_ENV)
        if not tmp:
            raise RuntimeError("ClamAV requires an isolated worker with a RAM workspace")
        yield from scan_clamav(fs, resumable(content_entries(), "clamav"), p["clamav"], errors, tmp, **({"activity": activity} if activity is not None else {}))
        complete("clamav")
    if "yara" in dets:
        from analizator.detect.yara_scan import Coverage, scan_yara

        coverage = Coverage()
        yield from scan_yara(fs, resumable(content_entries(coverage), "yara", coverage),
                             rules if rules is not None else _worker_rules(), errors,
                             coverage=coverage, **({"activity": activity} if activity is not None else {}))
        complete("yara", yara_coverage=coverage.summary())


def validate_clamav(cfg: Any, wanted: bool) -> dict[str, Any] | None:
    """The clamav detector needs its config; the config without the detector is an error."""
    if cfg is None and not wanted:
        return None
    if not wanted or cfg is None:
        raise ValueError("clamav detector and clamav config go together")
    from analizator.detect.clamav_scan import validate

    return validate(cfg)
