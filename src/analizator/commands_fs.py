"""Filesystem-level CLI commands: ls, scan, timeline. Evidence is only read (SPEC 4.1)."""
import argparse
import contextlib
import hashlib
import json
import sqlite3
import sys
from collections import Counter, defaultdict
from collections.abc import Callable, Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any
from uuid import uuid4
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from analizator import __version__, diagnostics
from analizator import timeline as tl
from analizator.cli_output import printable as printable
from analizator.cli_output import structured_stdout
from analizator.commands import EXIT_OK, EXIT_PARTIAL, _case
from analizator.contracts.types import Artifact, FileEntry, Partition
from analizator.detect.hashlist import HashDB
from analizator.fsbackend import InProcessFs, ScanResourceFailure, WorkerFs
from analizator.imageio import open_image
from analizator.isolated import IsolatedImage, open_evidence
from analizator.isolated import partition_table as scan_partitions
from analizator.known import (  # noqa: F401 - digests_from re-exported
    Scope,
    digests_from,
    hidden_paths,
    record_hashes_resumable,
)
from analizator.native_core import kernel
from analizator.parallel_scan_groups import Consumer
from analizator.plugins.registry import CLI_SPECS, STAGE_BY_MODULE
from analizator.plugins.standard.yara_scan import Coverage, compile_rules, validate_coverage
from analizator.private_output import private_opener
from analizator.progress_line import ProgressLine
from analizator.rules.installed import clamav_db, hashdb_path, is_keyword, use_lease, yara_rules
from analizator.scan_checklist import Checklist
from analizator.scan_classification import Packet, annotate
from analizator.scan_eta import ScanEta
from analizator.scan_live import LiveHits
from analizator.scan_metrics import ScanMetrics
from analizator.scan_priority import (
    FILE_ENGINES,
    FUSED_HASH_POLICY,
    KEY_BYTES,
    PHASES,
    REVIEW_MARKER,
    SHARDABLE,
    KnownOrder,
    review_options_stamp,
    review_scope_key,
    stage,
)
from analizator.scan_resume import checkpoint, fingerprint, sqlite_fingerprint
from analizator.timeutil import to_iso
from analizator.unlock import audit_details, key_id, secret

MAX_WARNINGS = 20


def default_fs_factory(img: Any, part: Partition) -> Any:
    from analizator.fs.tsk import FilesystemOpenError, TskVolume

    try:
        return TskVolume(img, part).open_filesystem()
    except FilesystemOpenError as exc:
        raise RuntimeError(f"cannot open filesystem: {exc}") from exc


FS_FACTORY: Callable[[Any, Partition], Any] = default_fs_factory
# Parsers run in the sandboxed worker (T-012f). Tests with fake filesystems switch this off.
USE_WORKER = True
# Projections of the built-in registry. Keep these names for callers/tests.
SCAN_DETECTORS = tuple((spec.artifact_modules[0], spec.id) for spec in CLI_SPECS)
SCAN_STAGE_BY_MODULE = STAGE_BY_MODULE


def select_partition(img: Any, index: int | None, sandbox: bool = True) -> Partition:
    return resolve_partition(img, index, scan_partitions(img, sandbox).partitions)


def resolve_partition(img: Any, index: int | None, partitions: tuple[Partition, ...]) -> Partition:
    """Resolve a partition from a validated table obtained for the same open image."""
    if not partitions:
        if index not in (None, 0):
            raise ValueError("image has no partition table; omit --partition")
        return Partition(0, 0, img.info().size, "none", "")
    if index is None:
        avail = ", ".join(str(p.index) for p in partitions)
        raise ValueError(f"--partition is required; available: {avail}")
    for p in partitions:
        if p.index == index:
            return p
    raise ValueError(f"no partition {index}")


def _in_process(img: Any) -> Any:
    """Tests without a worker: a container is then decoded here (never the CLI default)."""
    return open_image(img.path) if isinstance(img, IsolatedImage) else img


def _check_tz(tz: str | None) -> None:
    if tz:
        try:
            ZoneInfo(tz)
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise ValueError(f"unknown time zone {tz!r}") from exc


@contextlib.contextmanager
def opened(a: argparse.Namespace) -> Iterator[tuple[Any, Any, Partition]]:
    _check_tz(a.tz)
    safe = not getattr(a, "unsafe_no_sandbox", False)
    unlock = secret(a)  # legal basis and secret checked before any evidence is touched
    kid = key_id(a)
    if kid and not unlock:
        raise ValueError("--key-id needs an unlock option (--recovery-key-env, --password-env, ...)")
    dmg_password = unlock[1] if unlock and unlock[0] == "password" else None
    with open_evidence(a.image, sandbox=safe, secret=dmg_password) as img:
        part = select_partition(img, a.partition, sandbox=safe)
        volume = getattr(a, "volume", 0) or 0
        if not safe:
            print("WARNING: --unsafe-no-sandbox: evidence parsers run WITHOUT OS isolation", file=sys.stderr)
        snapshot, shadow = getattr(a, "snapshot", None), getattr(a, "shadow", None)
        if (snapshot is not None or shadow is not None) and not USE_WORKER:
            raise ValueError("--snapshot/--shadow need the worker")
        if snapshot is not None and shadow is not None:
            raise ValueError("--snapshot (APFS) and --shadow (VSS) exclude each other")
        fs = (WorkerFs(img, part, volume=volume, sandbox=safe, unlock=unlock, snapshot=snapshot, key_id=kid,
                       shadow=shadow)
              if USE_WORKER else InProcessFs(FS_FACTORY(_in_process(img), part)))
        yield img, fs, part
        bl = getattr(fs, "bitlocker", None)
        if bl:
            u = bl.get("unlocked_with") or {}
            print(f"BitLocker: unlocked with {printable(str(u.get('type')))} Identifier "
                  f"{{{printable(str(u.get('identifier')))}}}", file=sys.stderr)


def recorded_warnings(errors: list[str]) -> list[str]:
    """Stable full list for the case log; do not apply the terminal display limit."""
    return list(dict.fromkeys(e.encode("utf-8", "backslashreplace").decode("utf-8") for e in errors))


def _warn(errors: list[str]) -> None:
    uniq = list(dict.fromkeys(errors))
    for e in uniq[:MAX_WARNINGS]:
        print(f"warning: {printable(e)}", file=sys.stderr)
    if len(uniq) > MAX_WARNINGS:
        print(f"warning: ... {len(uniq) - MAX_WARNINGS} more", file=sys.stderr)


def _row(e: FileEntry, tz: str | None) -> dict[str, Any]:
    def t(ns: int | None) -> str | None:
        return None if ns is None else to_iso(ns, tz)

    return {"path": e.path, "inode": e.inode, "kind": e.kind, "size": e.size, "allocated": e.allocated,
            "mtime": t(e.mtime_ns), "atime": t(e.atime_ns), "ctime": t(e.ctime_ns), "btime": t(e.btime_ns)}


def cmd_ls(a: argparse.Namespace) -> int:
    path = "/" + a.path.strip("/")
    def show(e: FileEntry) -> None:
        row = _row(e, a.tz)
        if a.json:
            print(json.dumps(row))
        else:
            flag = " " if e.allocated else "*"
            print(f"{e.kind[0]}{flag} {e.size:>12} {row['mtime'] or '-':<32} {e.inode:>10} {printable(e.path)}")

    if a.hide_known and not a.case:
        raise ValueError("--hide-known needs --case (a case scanned with --hashdb)")
    with opened(a) as (_, fs, part):
        hidden = hidden_paths(a, part)
        errors = fs.walk(path, a.recursive, lambda e: None if e.path in hidden else show(e))
    _warn(errors)
    if hidden:
        print(f"hiding {len(hidden)} known files (NSRL/known-good) of this filesystem", file=sys.stderr)
    return EXIT_OK


def scope_view(a: argparse.Namespace) -> str | None:
    """APFS snapshot name or "vss:N" for a shadow copy: part of the known-files scope."""
    shadow = getattr(a, "shadow", None)
    return f"vss:{shadow}" if shadow is not None else getattr(a, "snapshot", None)


def cmd_shadows(a: argparse.Namespace) -> int:
    """Volume Shadow Copies of an NTFS partition (T-066)."""
    a.snapshot = a.shadow = None
    with opened(a) as (_, fs, _part):
        if not isinstance(fs, WorkerFs):
            raise ValueError("shadows needs the worker")
        stores = fs.vss_stores()
    for s in stores:
        ns = s.get("creation_ns")
        s["created"] = to_iso(ns, a.tz) if type(ns) is int and ns > 0 else None
    if a.json:
        print(json.dumps({"shadows": stores}, ensure_ascii=False))
        return EXIT_OK
    print(f"{len(stores)} shadow cop{'y' if len(stores) == 1 else 'ies'} (use --shadow N)")
    for s in stores:
        print(f"  {s['index']:>3}  {s['created'] or '-':<32} {s['shadow_copy_id']}  {printable(str(s['machine']))}")
    return EXIT_OK


def cmd_snapshots(a: argparse.Namespace) -> int:
    a.snapshot = None
    with opened(a) as (_, fs, _part):
        if not isinstance(fs, WorkerFs):
            raise ValueError("snapshots needs the worker")
        vols = fs.apfs_volumes()
    for v in vols:
        for s in v.get("snapshots", []):
            for k in ("create", "change"):
                ns = s.get(f"{k}_ns")
                s[k] = to_iso(ns, a.tz) if type(ns) is int and ns > 0 else None
    if a.json:
        print(json.dumps({"volumes": vols}, ensure_ascii=False))
        return EXIT_OK
    for v in vols:
        enc = " (encrypted)" if v.get("encrypted") else ""
        print(f"volume {v['index']}: {printable(str(v['name']))}{enc}, {len(v['snapshots'])} snapshot(s)")
        for s in v["snapshots"]:
            print(f"  xid={s['xid']:<10} {s['create'] or '-':<32} {printable(str(s['name']))}")
    return EXIT_OK


def _sandbox(a: argparse.Namespace | None = None) -> str:
    if not USE_WORKER:
        return "none (in-process)"
    from analizator.worker.supervisor import sandbox_mode

    return sandbox_mode(enabled=not getattr(a, "unsafe_no_sandbox", False))


def _evidence_sha(case: Any, image: str) -> str | None:
    for ev in reversed(case.db.list_evidence()):
        if ev["path"] == image:
            return ev["sha256"]
    return None


def _progress(line: ProgressLine, counts: Counter[str], eta: ScanEta,
              metrics: ScanMetrics) -> Callable[..., None]:
    """Throttled "<n> artifacts (<step> i/n NN% ETA ~t)" progress (progress_line.py); <stage> before
    the worker's first report."""

    def tick(stage: str, force: bool = False) -> None:
        if not force and not line.due():
            return
        suffix = f" | {metrics.text}" if metrics.text else ""
        line.show(f"{sum(counts.values())} artifacts ({eta.status() or stage}){suffix}", force)
    return tick


def _yara(spec: str | None) -> tuple[bytes, str, int, str] | None:
    """(rules, SHA-256, files, what was used for the audit log). 'installed' = compiled by `rules update`."""
    if not spec:
        return None
    if is_keyword(spec):
        data, digest, files, name = yara_rules(spec)
        return data, digest, files, f"installed:{name}"
    return (*compile_rules(spec), spec)


def _clamav(spec: str | None, max_mb: int) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """(worker config, audit record). Signatures are loaded once, in the worker, at scan time."""
    if not spec:
        return None
    from analizator.detect.clamav_lib import db_files, find_library
    from analizator.rules.clamav import SYSTEM, config, system_db

    if not 0 < max_mb <= 1024:
        raise ValueError("--clamav-max-size must be 1..1024 MB")
    used = spec
    if is_keyword(spec):
        db, name = clamav_db(spec)
        used = f"installed:{name}"
    else:
        db = system_db() if spec == SYSTEM else spec
        db_files(db)
    cfg = config(find_library(), db, max_mb << 20)
    return cfg, {"db": used, "dir": cfg["db"], "lib": cfg["lib"], "max_size": cfg["max_size"]}


def _disk_summary(fs_type: str, counts: Counter[str], severity: Counter[str], errors: list[str],
                  extra: dict[str, Any]) -> dict[str, Any]:
    warnings = len(dict.fromkeys(errors))
    return {"fs_type": fs_type, "artifacts": dict(counts), "by_severity": dict(severity),
            "errors": warnings, "status": "partial" if warnings else "complete", **extra}


def _audit_disk_done(case: Any, image: str, final: dict[str, Any], *, replay: bool) -> None:
    result = final["result"]
    details = {key: value for key, value in result.items() if key not in ("fs_type", "by_severity")}
    details["warning_details"] = recorded_warnings(final["warnings"])
    if "timing" in final:
        details["timing"] = final["timing"]
    run_id = final["run_id"]
    if replay:
        case.audit.append_scan_done_once(case.examiner, image, run_id, details)
    else:
        case.audit.append(case.examiner, "scan_done", image, details={**details, "run_id": run_id})
    diagnostics.event("scan_done", artifacts=sum(result["artifacts"].values()),
                      warnings=result["errors"], status=result["status"])


def cmd_scan(a: argparse.Namespace) -> int:
    with contextlib.ExitStack() as stack:
        stack.enter_context(use_lease(*(getattr(a, name, None) for name in ("hashdb", "yara", "clamav", "evtx_rules"))))
        return _cmd_scan(a, stack)


def _cmd_scan(a: argparse.Namespace, stack: contextlib.ExitStack) -> int:
    if not a.case:
        raise ValueError("--case is required for scan")
    deep = getattr(a, "deep_search", False)
    deep_runs = ()
    if deep:
        from analizator import case_scans

        incompatible = ("hashdb", "yara", "clamav", "evtx_rules", "preliminary", "gui_clamav_skipped")
        if any(getattr(a, name, False) for name in incompatible) or any(
                getattr(a, f"no_{name}", False) for _, name in SCAN_DETECTORS):
            raise ValueError("--deep-search runs separately from standard detectors and rule databases")
        deep_runs, verified = case_scans.read(Path(a.case))
        if not verified or not any(run.path == a.image and run.disk_source() and run.detectors for run in deep_runs):
            raise ValueError("DEEP SEARCH requires a saved standard scan of the same evidence and volume")
    pack = None
    if getattr(a, "evtx_rules", None):
        from analizator.detect.evtx_rules import load

        if getattr(a, "no_evtx", False):
            raise ValueError("--evtx-rules needs the evtx detector")
        pack = load(a.evtx_rules)
        if not pack.counts:
            raise ValueError("no supported EVTX rules, see evtx-rules --show-skipped")
    diagnostics.event("scan_config", partition=getattr(a, "partition", None), hashdb=bool(a.hashdb),
                      yara=bool(getattr(a, "yara", None)), clamav=bool(getattr(a, "clamav", None)))
    requested_hashdb = a.hashdb
    if is_keyword(a.hashdb):
        a.hashdb = hashdb_path(a.hashdb)[0]
    if a.hashdb and not Path(a.hashdb).is_file():
        raise ValueError(f"hash database not found: {a.hashdb}")
    preliminary_requested = getattr(a, "preliminary", False)
    if preliminary_requested and not a.hashdb:
        raise ValueError("--preliminary requires --hashdb")
    preliminary = bool(a.hashdb and not getattr(a, "hashdb_last", False))
    review = getattr(a, "gui_nsrl_review", False)
    review_resume = getattr(a, "gui_nsrl_resume", None)
    if (review or review_resume is not None) and (not preliminary or a.json
                                                or (review_resume and getattr(a, "rescan", False))):
        raise ValueError("invalid NSRL review options")
    rules = _yara(getattr(a, "yara", None))  # before the case: a bad rule set creates nothing
    from analizator.detect.clamav_lib import ClamAVUnavailable

    clam_spec = getattr(a, "clamav", None)
    skip_clam = getattr(a, "gui_clamav_skipped", False)
    if clam_spec and skip_clam:
        raise ValueError("ClamAV cannot be enabled and skipped in the same scan")
    try:
        clam = _clamav(clam_spec, getattr(a, "clamav_max_size", 100))
    except (OSError, ValueError, ClamAVUnavailable):
        if clam_spec and (token := getattr(a, "gui_clamav_preflight", None)):
            # This signal is emitted only before opening evidence, the case, or a checkpoint.
            print("clamav-preflight-failed: " + json.dumps(token), flush=True)
        raise
    skipped = {"skipped_detectors": {"clamav": "preflight_failed"}} if skip_clam else {}
    diagnostics.event("rules_ready", yara_files=rules[2] if rules else 0)
    case = _case(a)
    assert case is not None
    hdb = None
    hash_input: str | list[str | None] | None = None
    known = 0
    errors: list[str] = []
    counts: Counter[str] = Counter()
    severity: Counter[str] = Counter()
    line = ProgressLine(getattr(a, "progress", False))
    finalizing = False
    file_history_buffer: Any = None
    fused_in_progress = False
    history_outcome = "failed"
    run_id: str | None = None
    live = LiveHits()
    checklist = Checklist()
    checklist.plan(["open_source"])
    checklist.mark("open_source", "active")
    try:
        if a.hashdb:
            try:
                hash_input = sqlite_fingerprint(a.hashdb)
                hdb = HashDB(a.hashdb, readonly=True)
                if sqlite_fingerprint(a.hashdb) != hash_input:
                    raise ValueError("hash database changed while opening; retry the scan")
            except sqlite3.Error:
                raise ValueError("Invalid or unreadable hash database") from None
        with opened(a) as (img, fs, part), contextlib.ExitStack() as image_stack:
            if isinstance(fs, WorkerFs):
                fs.prepare_scan_catalog()
            from analizator.scan_priority import valid_header_routes
            from analizator.worker.tasks.fs_scan import scan_steps
            from analizator.worker.tasks.scan_index import valid_cursor, valid_file_resume

            dets = [n for _, n in SCAN_DETECTORS if not getattr(a, f"no_{n}", False)] + (["yara"] if rules else []) \
                + (["clamav"] if clam else [])
            if deep:
                dets = ["deep_formats"]
            if not dets and hdb is None:
                raise ValueError("no detectors enabled")
            members = img.handler().members if isinstance(img, IsolatedImage) else [a.image]
            source = [a.image, [fingerprint(m) for m in members], part.index, part.offset, part.length,
                      getattr(a, "volume", 0), getattr(a, "snapshot", None), getattr(a, "shadow", None)]
            source_id = hashlib.sha256(json.dumps(source).encode()).hexdigest()
            covered_by_standard: tuple[str, ...] = ()
            if deep:
                scope_key = (a.image, part.index, *source[5:])
                if not case_scans.standard_for_scope(deep_runs, scope_key, source_id):
                    raise ValueError("DEEP SEARCH requires a saved standard scan of the same unchanged evidence and volume")
                covered_by_standard = case_scans.deep_covered(deep_runs, scope_key, source_id)
            # Record the observed scan target and an unambiguous registration, not a byte verification.
            registrations = [ev["id"] for ev in case.db.list_evidence() if ev["path"] == a.image]
            evidence_id = registrations[0] if len(registrations) == 1 else None
            scan_origin = {"partition": part.index, "volume": source[5], "snapshot": source[6], "shadow": source[7],
                           "evidence_id": evidence_id,
                           "path_key": hashlib.sha256(a.image.encode("utf-8", "surrogatepass")).hexdigest()}
            clam_input = [clam[1], fingerprint(clam[1]["dir"])] if clam else None
            if hdb is not None and sqlite_fingerprint(a.hashdb) != hash_input:
                raise ValueError("hash database changed while opening the evidence; retry the scan")
            inputs = [*source, dets, hash_input, rules[1] if rules else None,
                      clam_input, _sandbox(a), audit_details(a)]

            def check_priority_inputs() -> None:
                if [fingerprint(m) for m in members] != source[1]:
                    raise ValueError("evidence changed during the preliminary scan; no complete result")
                if hash_input is not None and sqlite_fingerprint(a.hashdb) != hash_input:
                    raise ValueError("hash database changed during the preliminary scan; no complete result")
                if clam_input is not None and fingerprint(clam_input[0]["dir"]) != clam_input[1]:
                    raise ValueError("ClamAV signatures changed during the preliminary scan; no complete result")

            if skipped:
                inputs.append(skipped)
            if deep:
                # A changed coverage filter can no longer resume from the old routing boundary.
                inputs.append(["deep-formats-v3", list(covered_by_standard)])
            if preliminary:
                inputs.append(FUSED_HASH_POLICY)
            elif hash_input is not None:
                inputs.append("nsrl-last-v2-all-allocated")
            rescan = getattr(a, "rescan", False)
            job = stack.enter_context(checkpoint(case, "disk", inputs, rescan=rescan))
            pending = job.pending_finalization()
            if review_resume is not None and (review_resume != job.key or (
                    job.state.get("nsrl_review") is not True
                    and (pending is None or pending.get("nsrl_review") is not True))):
                raise ValueError("NSRL review checkpoint no longer matches the evidence, rules or scan options")
            if pending:
                checklist.plan(["open_source", "finalize"], done=["open_source"])
                checklist.mark("finalize", "active")
                finalizing = True
                if pending["rules_pending"]:
                    pending["warnings"].append("EVTX rules were interrupted; run evtx-rules to verify the result")
                    pending["result"]["errors"] = len(dict.fromkeys(pending["warnings"]))
                    pending["result"]["status"] = "partial"
                    pending["rules_pending"] = False
                    job.save_finalization(pending)
                _audit_disk_done(case, a.image, pending, replay=True)
                job.clear_finalization()
                finalizing = False
                if not rescan:
                    checklist.mark("finalize", "done")
                    return _print_disk_summary(a, pending["result"], pending["warnings"])
            if isinstance(fs, WorkerFs):
                from analizator.scan_ram import scan_ram

                reserve = fs.engine_reserve(bool(rules)) if clam else 0
                image_stack.enter_context(scan_ram(fs, checklist.image_ram if checklist.enabled else None,
                                                   engine_reserve=reserve))
            job.identify_disk_findings(source_id)
            run_id = str(uuid4())
            from analizator import file_scan_history
            from analizator.scan_history_trace import Buffer

            with job.db:
                file_scan_history.begin(job.db, run_id=run_id, source_id=source_id, job_key=job.key,
                                        origin=scan_origin, detectors=[*dets, *(["hashes"] if hdb is not None else [])])
            file_history_buffer = Buffer(job.db, run_id)
            if isinstance(fs, WorkerFs):
                fs.file_history_sink = file_history_buffer.add
            fresh_header_run = not any(
                n in job.state for n in ("cursor", "file_cursor", "file_cursors")
            )
            from analizator.server_coverage import TEXT_SERVER_STAGES

            # Never switch the walking order of a server stage whose earlier
            # cursor came from the legacy filesystem enumeration.
            known_cursors = job.state.get("file_cursors") or {}
            if not isinstance(known_cursors, dict):
                raise ValueError("invalid saved file detector cursors")
            if isinstance(single := job.state.get("file_cursor"), dict) and isinstance(single.get("name"), str):
                known_cursors = {**known_cursors, single["name"]: single}
            server_stages = tuple(n for n in ("mysql", *TEXT_SERVER_STAGES) if n in dets and (
                n not in known_cursors or (isinstance(known_cursors[n], dict)
                                         and known_cursors[n].get("typed_server") is True)))
            header_run = job.state.get("header_run")
            reuse_header = (header_run is None and fresh_header_run and not deep and "signatures" not in dets
                            and bool({"evtx", "minidump", "browsers", *server_stages}.intersection(dets)))
            if reuse_header:
                header_run = file_scan_history.latest_classification(job.db, source_id)
            if header_run is not None and isinstance(fs, WorkerFs):
                saved_routes = file_scan_history.routed_files(job.db, header_run, source_id=source_id, job_key=job.key,
                                                               server_stages=server_stages)
                fs.type_routes = saved_routes

            counts.update(job.state.get("counts", {}))
            severity.update(job.state.get("severity", {}))
            errors.extend(job.state.get("warnings", []))
            completed = list(job.state.get("done", []))
            yara_coverage = job.state.get("yara_coverage")
            native_plan = kernel("ScanPlan")
            scheduler = native_plan(FILE_ENGINES, PHASES) if native_plan else None
            if scheduler is not None and all(type(n) is str and n.isascii() for n in completed):
                primary_headers, after_headers, phases, groups, first_phase = scheduler.schedule(
                    dets, preliminary, completed, scan_steps)
            else:
                primary_headers = [n for n in dets if n == "signatures"] if preliminary else []
                after_headers = [n for n in dets if n not in primary_headers]
                phases = ((PHASES[0], after_headers), (PHASES[1], [d for d in after_headers if d in FILE_ENGINES])
                          ) if preliminary else ((None, dets),)
                groups = list(dict.fromkeys([*primary_headers,
                                             *(name for phase, detectors in phases for name in scan_steps(detectors, phase))]))
                if [name for name in groups if name in completed] != completed:
                    raise ValueError("invalid disk checkpoint")
                if preliminary:
                    first_phase = set(scan_steps(primary_headers)) | set(scan_steps(after_headers, PHASES[0]))
                    if any(name.endswith("_recognized") for name in completed) and not first_phase.issubset(completed):
                        raise ValueError("invalid preliminary checkpoint")
            preliminary_info = job.state.get("preliminary")
            hash_fields = ("hash_cursor", "hash_known", "hash_done", "fused_run")
            hash_state = {k: job.state[k] for k in hash_fields if k in job.state}
            non_header_groups = [n for n in groups if n not in primary_headers]
            plan = ["open_source", *(["hashes"] if preliminary else []), *primary_headers, *non_header_groups,
                    *(["clamav"] if skipped else []), *(["hashes"] if hdb is not None and not preliminary else []),
                    *(["evtx_rules"] if pack is not None else []), "finalize"]

            def checklist_plan(*, hashes_done: bool = False) -> None:
                checklist.plan(plan, done=["open_source", *completed, *(["hashes"] if hashes_done else [])],
                               skipped=["clamav"] if skipped else [])

            checklist_plan()
            observer: dict[str, Any] = {"observe": checklist.observe}
            preview = live.hit if live.prefix else None
            if preview is not None:
                observer["preview"] = preview

            case.audit.append(case.examiner, "scan_start", a.image, sha256=_evidence_sha(case, a.image),
                              details={"partition": part.index, "offset": part.offset, "resumed": list(completed),
                                       "run_id": run_id, "source_id": source_id,
                                       **({"deep_search": True, "deep_standard_covered": list(covered_by_standard)} if deep else {}),
                                       **({"gui_supplement": True} if getattr(a, "gui_supplement", False) else {}),
                                       "rescan": rescan, "signature_cursor": job.state.get("cursor"),
                                       "hash_cursor": job.state.get("hash_cursor"),
                                       "file_cursor": job.state.get("file_cursor"),
                                       "file_cursors": job.state.get("file_cursors"),
                                       "volume": getattr(a, "volume", 0),
                                       "snapshot": getattr(a, "snapshot", None),
                                       "shadow": getattr(a, "shadow", None),
                                       "detectors": dets + (["hashes"] if hdb else []), "hashdb": a.hashdb,
                                       "tool_version": __version__, "sandbox": _sandbox(a), **audit_details(a),
                                       "parser_process": "worker" if USE_WORKER else "in-process",
                                       **({"preliminary": True} if preliminary_requested else {}),
                                       "yara": {"path": rules[3], "sha256": rules[1], "files": rules[2]}
                                       if rules else None, "clamav": clam[1] if clam else None, **skipped})

            def remaining(requested: list[str], phase: str | None) -> list[str]:
                if scheduler is not None:
                    return scheduler.remaining(requested, phase, completed)
                return [n for n in requested if stage(n, phase) not in completed
                        and not (n == "cron" and stage("shellhistory", phase) in completed)]

            shown_counts = counts.copy()
            scan_fs_type = job.state.get("fs_type", "unknown")
            pending_counts: dict[int, Counter[str]] = defaultdict(Counter)
            pending_severity: dict[int, Counter[str]] = defaultdict(Counter)
            stage_warnings: dict[str, list[str]] = {}

            def saved_state(warnings: list[str], **extra: Any) -> dict[str, Any]:
                state = {"done": completed, "counts": counts, "severity": severity, "warnings": warnings,
                         "yara_coverage": yara_coverage, "fs_type": scan_fs_type, **hash_state, **extra}
                if header_run is not None:
                    state["header_run"] = header_run
                if preliminary_info is not None:
                    state["preliminary"] = preliminary_info
                if review_resume is not None or job.state.get("nsrl_review") is True:
                    state["nsrl_review"] = True
                if state.get("nsrl_review") is True:
                    state["hash_policy"] = FUSED_HASH_POLICY
                if len(file_resumes) == 1:
                    state["file_cursor"] = next(iter(file_resumes.values()))
                elif file_resumes:
                    state["file_cursors"] = file_resumes
                return state

            cursor = job.state.get("cursor")
            last_saved = cursor[0] if cursor and valid_cursor(cursor) else 0

            def read_file_resumes() -> dict[str, dict[str, Any]]:
                single, saved = job.state.get("file_cursor"), job.state.get("file_cursors")
                if single is not None:
                    if type(single) is not dict or saved is not None:
                        raise ValueError("invalid file detector checkpoint")
                    saved = {str(single.get("name")): single}
                if saved is None:
                    return {}
                if type(saved) is not dict or cursor is not None or not set(saved) <= set(groups) - set(completed):
                    raise ValueError("invalid file detector checkpoint")
                result = {}
                for name, value in saved.items():
                    if type(value) is not dict or not valid_file_resume({k: value.get(k) for k in ("name", "cursor")}) or value["name"] != name:
                        raise ValueError("invalid file detector checkpoint")
                    if "header_routes" in value:
                        routed = value["header_routes"]
                        if (not valid_header_routes(routed) or name != "signatures"
                                or not set(routed) <= set(groups) - set(completed) - set(saved)):
                            raise ValueError("invalid shared header checkpoint")
                    if name.startswith("yara"):
                        validate_coverage(value.get("yara_coverage"))
                    if preliminary and name.endswith("_recognized") and not first_phase.issubset(completed):
                        raise ValueError("invalid preliminary file checkpoint")
                    result[name] = value
                return result

            file_resumes = read_file_resumes()
            eta, metrics = ScanEta(estimate=not preliminary), ScanMetrics()
            tick = _progress(line, shown_counts, eta, metrics)

            def publish_lane(lane: int, *, review_handoff: tuple[str, str, bool] | None = None,
                             **extra: Any) -> None:
                nonlocal scan_fs_type
                file_history_buffer.drain(force=True)
                if fs.fs_type != "unknown":
                    scan_fs_type = fs.fs_type
                counts.update(pending_counts.pop(lane, {}))
                severity.update(pending_severity.pop(lane, {}))
                warnings = list(dict.fromkeys([*errors, *(w for items in stage_warnings.values() for w in items)]))
                state = saved_state(warnings, **extra)
                if review_handoff is not None:
                    job.publish(state, lane=lane, review_handoff=review_handoff)
                elif lane:
                    job.publish(state, lane=lane)
                else:
                    job.publish(state)

            def report(base: int, *, lane: int = 0, stages: list[str] | None = None,
                       lane_status: tuple[ScanEta, ScanMetrics, Callable[..., None]] | None = None
                       ) -> Callable[[dict[str, Any]], None]:
                ordered = stages if stages is not None else groups
                # Coverage from the last run is the baseline. This run's cursor reports are cumulative.
                coverage_base = {name: mark["yara_coverage"] for name, mark in file_resumes.items()
                                 if name in ordered and "yara_coverage" in mark}

                def on(d: dict[str, Any]) -> None:
                    nonlocal last_saved, yara_coverage, cursor, header_run
                    file_history_buffer.drain()
                    kind = d.get("phase")
                    if kind in ("signature_cursor", "file_cursor", "complete"):
                        warnings = d.get("warnings")
                        if (type(warnings) is not list or len(warnings) > 100
                                or any(type(w) is not str or len(w) > 512 for w in warnings)):
                            raise ValueError("invalid detector checkpoint warnings")
                    if kind == "signature_cursor":
                        mark = d.get("cursor")
                        if (lane or base != 0 or groups[:1] != ["signatures"] or "signatures" in completed
                                or mark is None or not valid_cursor(mark) or not last_saved < mark[0] <= eta.files
                                or file_resumes):
                            raise ValueError("invalid signature checkpoint")
                        last_saved, cursor = mark[0], mark
                        stage_warnings["signatures"] = warnings
                        publish_lane(lane, cursor=mark)
                        return
                    if kind in ("file_cursor", "complete"):
                        name = d.get("name")
                        if name != next((n for n in ordered if n not in completed), None) or name is None:
                            raise ValueError("invalid detector checkpoint")
                        saved = file_resumes.get(name)
                        routed = d.get("header_routes", [])
                        if "header_routes" in d and (
                                not valid_header_routes(routed) or name != "signatures" or preliminary
                                or not set(routed) <= set(ordered) - set(completed) - set(file_resumes)
                                or (saved is not None and saved.get("header_routes") != routed)):
                            raise ValueError("invalid shared header progress")
                        known_coverage = coverage_base.get(name)
                        if kind == "file_cursor":
                            mark = {"name": name, "cursor": d.get("cursor")}
                            if (not valid_file_resume(mark) or cursor is not None
                                    or (saved and mark["cursor"][0] <= saved["cursor"][0])):
                                raise ValueError("invalid file detector checkpoint")
                            if name.startswith("yara"):
                                incoming = validate_coverage(d.get("yara_coverage"))
                                mark["yara_coverage"] = (_sum_yara_coverage(known_coverage, incoming)
                                                         if known_coverage is not None else incoming)
                            elif "yara_coverage" in d:
                                raise ValueError("unexpected file detector coverage")
                            if routed:
                                mark["header_routes"] = routed
                            if (name in server_stages and isinstance(fs, WorkerFs) and fs.type_routes is not None
                                    and name in fs.type_routes):
                                mark["typed_server"] = True
                            file_resumes[name] = mark
                        else:
                            if "yara_coverage" in d:
                                incoming = validate_coverage(d["yara_coverage"])
                                if known_coverage is not None:
                                    incoming = _sum_yara_coverage(known_coverage, incoming)
                                if name == "yara_recognized" and yara_coverage is not None:
                                    incoming = _sum_yara_coverage(yara_coverage, incoming)
                                elif name not in ("yara", "yara_unrecognized") or yara_coverage is not None:
                                    raise ValueError("unexpected YARA coverage")
                                yara_coverage = incoming
                            elif name in ("yara", "yara_unrecognized", "yara_recognized") and preliminary:
                                raise ValueError("missing YARA coverage")
                            completed[:] = [n for n in groups if n == name or n in completed
                                            or n in routed]
                            file_resumes.pop(name, None)
                            if name == "signatures":
                                cursor, last_saved = None, 0
                                if (fresh_header_run and not routed and not warnings and file_history_buffer.classified
                                        and isinstance(fs, WorkerFs)):
                                    file_history_buffer.drain(force=True)
                                    routes = file_scan_history.routed_files(job.db, run_id, source_id=source_id,
                                                                            job_key=job.key, server_stages=server_stages)
                                    file_scan_history.freeze_classification(job.db, run_id)
                                    header_run = run_id
                                    fs.type_routes = routes
                        stage_warnings[name] = warnings
                        publish_lane(lane)
                        if kind == "complete":
                            checklist.mark(name, "done")
                            for routed_name in routed:
                                checklist.mark(routed_name, "done")
                        return
                    if lane_status is None:
                        checklist.observe(-1, d, worker_only=False)
                    if kind == "discovery":
                        return
                    active_eta, active_metrics, active_tick = lane_status or (eta, metrics, tick)
                    active_eta.feed(d, base)
                    if line.lines or line.tty:
                        active_metrics.sample(d, active_eta)
                    active_tick("detectors", force=kind == "step" and d.get("files") == 0)
                return on

            def store(name: str, *, preview_here: bool = True, lane: int = 0) -> Callable[[Artifact], None]:
                def sink(art: Artifact) -> None:
                    # Trusted host-side attribution: evidence text cannot override the file scope.
                    art = replace(art, data={**art.data, "scan_source": source_id, "scan_origin": scan_origin})
                    if preview_here and preview is not None:
                        art = preview(art)
                    if lane:
                        job.stage(art, lane=lane)
                    else:
                        job.stage(art)
                    pending_counts[lane][name] += 1
                    shown_counts[name] += 1
                    pending_severity[lane][str(art.data.get("severity", "-"))] += 1
                    tick(name)
                return sink

            from analizator.scan_pipeline import Pipeline

            pipeline: Pipeline | None = None
            classified_rows: list[file_scan_history.Record] = []

            def flush_classification() -> None:
                if classified_rows:
                    file_scan_history.write(job.db, run_id, classified_rows)
                    classified_rows.clear()

            def save_hash(mark: list[Any] | None, total: int) -> None:
                nonlocal header_run
                hash_state.clear()
                hash_state.update(hash_known=total, hash_done=mark is None)
                flush_classification()
                hash_state["fused_run"] = run_id
                if preliminary and mark is None:
                    check_priority_inputs()
                    if primary_headers:
                        completed.insert(0, "signatures")
                    if isinstance(fs, WorkerFs):
                        routes = file_scan_history.routed_files(job.db, run_id, source_id=source_id,
                                                                job_key=job.key, server_stages=server_stages)
                        if not errors:
                            file_scan_history.freeze_classification(job.db, run_id)
                        header_run = run_id
                        fs.type_routes = routes
                if mark is not None:
                    hash_state["hash_cursor"] = mark
                publish_lane(0, **({"cursor": cursor} if cursor is not None else {}))
                if pipeline is not None:
                    pipeline.publish()

            def digest_alert(sink: Callable[[Artifact], None], path: str, inode: int, reason: str) -> None:
                # SQLite TEXT cannot represent a lone UTF-16 surrogate in an evidence path.
                if any(0xd800 <= ord(c) <= 0xdfff for c in path):
                    path = printable(path)
                kind = "file_digest_unreadable" if reason == "read" else "file_digest_integrity"
                sink(Artifact("scan.integrity", kind, path, None,
                              {"severity": "high", "reason": reason, "source_inode": inode}))

            def resume_digest_history() -> None:
                if hash_state.get("hash_cursor") is None:
                    return
                previous = hash_state.get("fused_run")
                if not isinstance(previous, str) or hash_state.get("hash_done") is True:
                    raise ValueError("classification checkpoint lacks its committed file history")
                file_scan_history.carry_classification(job.db, previous, run_id)

            read_summary = "Incomplete hashes: see failed reads in file history"
            read_summary_saved = read_summary in errors
            unreadable_sink = store("hashes")

            def remember_digest(packet: Packet, recognized: bool) -> None:
                nonlocal read_summary_saved
                reason = packet.hash_reason
                if reason == "read":
                    # Deduplicate the summary only. Every failed file belongs
                    # to its own checkpoint, regardless of earlier restarts.
                    if not read_summary_saved:
                        errors.append(read_summary)
                        read_summary_saved = True
                    digest_alert(unreadable_sink, packet.entry.path, packet.entry.inode, reason)
                if packet.read_error is not None:
                    errors.append(f"{packet.entry.path}: classification hash: {packet.read_error}")
                classified_rows.append(file_scan_history.Record(
                    packet.entry, detector="hashes",
                    state="checked" if reason is None else "failed" if reason == "read" else "skipped",
                    reason="reference_known" if recognized else reason or "digest_saved",
                    sha256=packet.digest.sha256 if packet.digest is not None else None))
                if len(classified_rows) >= 256:
                    flush_classification()

            packed = b""

            def classify_known() -> None:
                nonlocal packed, known, preliminary_info, eta, metrics, tick, fused_in_progress
                eta, metrics = ScanEta(estimate=False), ScanMetrics()
                tick = _progress(line, shown_counts, eta, metrics)
                assert hdb is not None
                order = KnownOrder(job.db)
                scope = Scope.of(a.image, part.index, getattr(a, "volume", 0), scope_view(a))
                line.show("preliminary: hash database and file types in one pass", force=True)
                checklist.mark("hashes", "active")
                hash_sink = store("hashes")
                signature_sink = store("signatures")
                fused_in_progress = True
                resume_digest_history()

                def classified(packet: Packet, recognized: bool) -> None:
                    remember_digest(packet, recognized)
                    if pipeline is not None and not recognized:
                        pipeline.stage(packet.entry)
                    Record = file_scan_history.Record

                    def remember(e: FileEntry, *, file_type: str | None = None, detector: str | None = None,
                                 state: Any = None, reason: str | None = None) -> None:
                        if primary_headers:
                            classified_rows.append(Record(e, file_type, detector, state, reason))
                        elif file_type is not None:
                            classified_rows.append(Record(e, file_type))

                    from types import SimpleNamespace

                    for finding in annotate(packet, SimpleNamespace(record=remember)):
                        if primary_headers:
                            signature_sink(finding)
                    if len(classified_rows) >= 256:
                        flush_classification()

                known = record_hashes_resumable(job, scope, fs, hdb, hash_sink, errors, report(0), save_hash,
                                                on_known=order.add, on_classification=classified)
                fused_in_progress = False
                digest_workers = getattr(fs, "digest_workers", 1)
                if digest_workers > 1:
                    line.show(f"preliminary: classification completed with {digest_workers} workers", force=True)
                packed = order.pack()
                classification = {"known": known, "order_sha256": hashlib.sha256(packed).hexdigest(),
                                  "deferred": len(packed) // KEY_BYTES, "limit_exceeded": False}
                if preliminary_info is not None and preliminary_info != classification:
                    raise ValueError("preliminary file classification changed; use Rescan")
                if preliminary_info is None:
                    preliminary_info = classification
                    publish_lane(0)
                checklist.mark("hashes", "done")
                if primary_headers:
                    checklist.mark("signatures", "done")

            def classify_and_dispatch() -> None:
                nonlocal pipeline
                from copy import copy
                from functools import partial
                from threading import Lock

                from analizator.parallel_digests import ReadCache, available_memory

                if not isinstance(fs, WorkerFs) or not fs._sandbox:
                    classify_known()
                    return
                engines: list[str] = [n for n in ("clamav", "yara") if n in after_headers]
                # After interruption the normal phase replays the full catalog
                # against each detector's own validated prefix, including any backlog.
                fresh = engines and not (hash_state or completed or file_resumes or cursor)
                pools, budget = fs.pipeline_plan(engines) if fresh else ({}, 0)
                if not pools:
                    with contextlib.suppress(ImportError, OSError):
                        budget = min(64 << 20, max(0, available_memory()) // 64)
                cache = ReadCache(budget)
                fs.feed_cache = cache if fs._scan_blocks is None else None

                def release_cache() -> None:
                    fs.feed_cache = None
                    cache.close()
                    diagnostics.event("scan_read_cache", hits=cache.hits, reused_bytes=cache.reused)

                stack.callback(release_cache)
                if not pools:
                    classify_known()
                    return
                lock = Lock()
                pipe = Pipeline(job.db)
                tasks: dict[str, Callable[[], list[str]]] = {}
                for lane, name in enumerate((n for n in engines if n in pools), 1):
                    step = stage(name, PHASES[0])
                    engine = copy(fs)
                    if name == "clamav":
                        # Only committed entries reach the feed. A separate read-only
                        # connection looks up this run, source, job and file identity.
                        engine.digest_cache = file_scan_history.DigestCache(
                            case.dir / "case.db", run_id, source_id, job.key)
                    engine._catalog = None
                    engine.type_routes = None
                    status = ScanEta(estimate=False), ScanMetrics()
                    progress = report(0, lane=lane, stages=[step],
                                      lane_status=(*status, _progress(line, shown_counts, *status)))
                    tasks[name] = partial(
                        engine.scan_parallel, name, pools[name], pipe.forward(store(name, lane=lane)),
                        rules[0] if name == "yara" and rules else None,
                        clam[0] if name == "clamav" and clam else None,
                        pipe.forward(progress), (PHASES[0], b""), read_lock=lock,
                        feed=partial(pipe.walk, name))
                fs.digest_pool = pools["groups"], lock
                pipeline = pipe
                try:
                    with pipe.run(tasks, errors):
                        classify_known()
                finally:
                    fs.digest_pool = None
                    pipeline = None
                # Subsequent pools budget against currently available memory.
                cache.freeze_budget()

            def require_valid_digests(digest_run: str) -> None:
                # The classifier has just published its committed history, including on resume.
                # Never continue on the strength of the known-file list if its recorded hash
                # decisions no longer have corresponding SHA-256 values.
                gaps = file_scan_history.invalid_checked_digests(job.db, digest_run, source_id, job.key)
                if not gaps:
                    return
                sink = store("hashes")
                for path, inode, reason in gaps[:32]:
                    digest_alert(sink, path, inode, reason)
                publish_lane(0)
                amount = "at least 33 files" if len(gaps) == 33 else f"{len(gaps)} file(s)"
                raise ValueError(f"SHA-256 integrity error: missing or invalid saved digest for {amount} marked as hashed. "
                                 "The scan stopped before using these results. See ALERTS.")

            def run_detectors(phase: str | None, dets: list[str], *, streaming: bool = False) -> None:
                nonlocal eta, metrics, tick
                tick("detectors", force=True)
                priority = (phase, packed) if phase is not None else None

                def detected_by(art: Artifact) -> str:
                    # Deep formats reuses canonical EVTX records without marking the normal EVTX stage complete.
                    return "deep_formats" if deep else SCAN_STAGE_BY_MODULE.get(art.module, art.module)

                def accept(art: Artifact) -> None:
                    store(detected_by(art))(art)

                def accept_parallel(art: Artifact) -> None:
                    store(detected_by(art), preview_here=False)(art)

                def serial(items: list[str], mark: list[Any] | None = None, *,
                           header_routes: tuple[str, ...] = ()) -> None:
                    options: dict[str, Any] = {"streaming": True} if streaming else {}
                    if priority is not None:
                        options["priority"] = priority
                    if items == ["deep_formats"] and covered_by_standard:
                        options["deep_covered"] = covered_by_standard
                    steps = list(dict.fromkeys(scan_steps(items, phase)))
                    if header_routes:
                        options["header_routes"] = header_routes
                        steps.extend(header_routes)
                    resumes = [file_resumes[name] for name in steps if name in file_resumes]
                    if len(resumes) > 1:
                        for unit in detector_units(items):
                            serial(unit, mark)
                            mark = None
                        return
                    if resumes:
                        options["file_resume"] = resumes[0]
                    if (len(items) > 1 and isinstance(fs, WorkerFs) and fs.type_routes is not None
                            and any(n in fs.type_routes for n in items)):
                        for unit in detector_units(items):
                            serial(unit, mark)
                            mark = None
                        return
                    errors.extend(fs.scan(items, accept, rules[0] if rules and "yara" in items else None,
                                          clam[0] if clam and "clamav" in items else None,
                                          on_progress=report(0, stages=steps), cursor=mark, **options))
                    for name in steps:
                        stage_warnings.pop(name, None)

                from analizator.parallel_scan_groups import detector_units

                def ready(index: int, steps: list[str]) -> Consumer:
                    lane = index + 1
                    group_eta, group_metrics = ScanEta(estimate=False), ScanMetrics()
                    group_tick = _progress(line, shown_counts, group_eta, group_metrics)

                    def write(art: Artifact) -> None:
                        store(detected_by(art), preview_here=False, lane=lane)(art)

                    def finish(warnings: list[str]) -> None:
                        if not set(steps).issubset(completed) or job.has_pending(lane):
                            raise ValueError("detector group lacks a valid completion")
                        errors.extend(warnings)
                        changed = bool(warnings) or any(stage_warnings.get(name) for name in steps)
                        for name in steps:
                            stage_warnings.pop(name, None)
                        if changed:
                            publish_lane(lane)

                    return write, report(0, lane=lane, stages=steps, lane_status=(group_eta, group_metrics, group_tick)), finish

                def parallel_options() -> dict[str, Any]:
                    return {"ready": ready, "file_resumes": file_resumes.copy()}

                def file_options(name: str) -> dict[str, Any]:
                    mark = file_resumes.get(stage(name, phase))
                    return {**({"file_cursor": mark["cursor"]} if mark else {}),
                            **({"deep_covered": covered_by_standard}
                               if name == "deep_formats" and covered_by_standard else {})}

                choose_plan = getattr(fs, "detector_plan", None)
                choose_groups = getattr(fs, "group_plan", None)
                tail = [name for name in ("clamav", "yara") if name in dets]
                prefix = [name for name in dets if name not in tail]
                def begin_group() -> Callable[[dict[str, Any]], None]:
                    nonlocal eta, metrics, tick
                    eta = ScanEta(estimate=False)
                    metrics = ScanMetrics()
                    tick = _progress(line, shown_counts, eta, metrics)
                    return report(0)

                choose_mixed = getattr(fs, "mixed_plan", None)
                # Finish the shared header phase before starting any independent parser.
                # A legacy signature cursor cannot cover outputs from newly paired parsers.
                if prefix[:1] == ["signatures"]:
                    signature_config = (choose_plan("signatures") if choose_plan and not streaming
                                        and cursor is None else None)
                    route_resume = file_resumes.get("signatures", {}).get("header_routes")
                    # Continue an already checkpointed paired pass, but don't
                    # analyze EVTX or minidumps during fresh classification.
                    header_routes = tuple(route_resume or ())
                    prefix = [n for n in prefix[1:] if n not in header_routes]
                    header_steps = [stage("signatures", phase), *header_routes]
                    if signature_config is None:
                        serial(["signatures"], cursor, header_routes=header_routes)
                    else:
                        begin_group()
                        line.show(f"SIGNATURES: priority scan with {signature_config.workers} workers", force=True)
                        options = file_options("signatures")
                        if header_routes:
                            options["header_routes"] = header_routes
                        errors.extend(fs.scan_parallel("signatures", signature_config, accept_parallel,
                                                       None, None, report(0, stages=header_steps),
                                                       priority, preview=preview, **options))
                    if not set(header_steps).issubset(completed):
                        raise ValueError("the signatures phase did not report completion")
                    if not prefix and not tail:
                        return
                if len(prefix) == 1 and prefix[0] in SHARDABLE and choose_plan and not streaming and not cursor:
                    name = prefix[0]
                    config = choose_plan(name)
                    if config is not None:
                        progress = begin_group()
                        line.show(f"{name.upper()}: scanning with {config.workers} workers", force=True)
                        errors.extend(fs.scan_parallel(name, config, accept_parallel, None, None, progress, priority,
                                                       preview=preview, **file_options(name)))
                        prefix = []
                        if not tail:
                            return
                mixed = {}
                units = detector_units(prefix)
                if choose_mixed and tail and not streaming and not cursor:
                    mixed = choose_mixed(len(units), tail) if len(units) >= 2 else {}
                    yara_rules = rules[0] if rules else None
                    clam_config = clam[0] if clam else None
                    if mixed:
                        names = " and ".join(name.upper() if name == "yara" else "ClamAV" for name in tail)
                        line.show(f"scanning structural detectors and {names} together", force=True)
                        options = parallel_options()
                        fs.scan_mixed(units, mixed, accept_parallel, begin_group, errors.extend,
                                      yara_rules, clam_config, priority, **options, **observer)
                        return
                    mixed = choose_mixed(0, tail)
                configs = {name: choose_plan(name) for name in tail} if choose_plan and not streaming else {}
                group_config = choose_groups() if choose_groups and len(prefix) > 1 and not streaming and not cursor else None
                lanes = units if group_config else []
                parallel_prefix = group_config is not None and len(lanes) > 1
                if not mixed and not any(configs.values()) and not parallel_prefix:
                    serial(prefix + tail, cursor)
                    return

                if group_config is not None and parallel_prefix:
                    line.show(f"scanning independent detectors with {min(len(lanes), group_config.workers)} workers", force=True)

                    options = parallel_options()
                    fs.scan_groups(lanes, group_config, accept_parallel, begin_group, errors.extend, priority,
                                   **options, **observer)
                elif prefix:
                    serial(prefix, cursor)
                if mixed:
                    line.show("scanning ClamAV and YARA together", force=True)
                    options = parallel_options()
                    fs.scan_mixed([], mixed, accept_parallel, begin_group, errors.extend, yara_rules, clam_config, priority,
                                  **options, **observer)
                    return
                for name in tail:
                    config = configs.get(name)
                    eta = ScanEta(["hashes"] if hdb is not None and not preliminary else [],
                                  estimate=not preliminary and config is None)
                    metrics = ScanMetrics()
                    tick = _progress(line, shown_counts, eta, metrics)
                    if config is None:
                        serial([name])
                        continue
                    line.show(f"{name.upper()}: scanning with {config.workers} workers", force=True)
                    options = file_options(name)
                    errors.extend(fs.scan_parallel(name, config, accept_parallel,
                                                   rules[0] if rules and name == "yara" else None,
                                                   clam[0] if clam and name == "clamav" else None,
                                                   report(0), priority, preview=preview, **options))

            for phase, requested in phases:
                if preliminary and phase == "unrecognized":
                    check_priority_inputs()
                    classify_and_dispatch()
                    digest_run = hash_state.get("fused_run")
                    if not isinstance(digest_run, str) or hash_state.get("hash_done") is not True:
                        raise ValueError("the fused scan did not confirm its saved SHA-256 history")
                    require_valid_digests(digest_run)
                    if (isinstance(fs, (WorkerFs, InProcessFs))
                            and file_scan_history.DIGEST_CACHE_DETECTORS.intersection(after_headers)):
                        fs.digest_cache = file_scan_history.DigestCache(case.dir / "case.db", digest_run,
                                                                       source_id, job.key)
                    if not set(primary_headers).issubset(completed):
                        raise ValueError("the fused file signature pass did not finish")
                dets = remaining(requested, phase)
                if cursor is not None and (not valid_cursor(cursor) or dets[:1] != ["signatures"]):
                    raise ValueError("invalid signature checkpoint")
                if not dets:
                    continue
                if preliminary:
                    check_priority_inputs()
                if phase == "recognized":
                    if not first_phase.issubset(completed):
                        raise ValueError("the unrecognized file pass did not finish")
                    line.show("preliminary: first analysis ready", force=True)
                    if review and review_resume is None:
                        handoff_scope = review_scope_key(a.image, part.index, *source[5:])
                        handoff_stamp = review_options_stamp(
                            (name for _, name in SCAN_DETECTORS if getattr(a, f"no_{name}", False)),
                            requested_hashdb, getattr(a, "yara", None), clam_spec, preliminary_requested)
                        publish_lane(0, nsrl_review=True, review_handoff=(handoff_scope, handoff_stamp, skip_clam))
                        case.audit.append(case.examiner, "scan_nsrl_review", a.image,
                                          details={"run_id": run_id, "source_id": source_id,
                                                   "artifacts": sum(counts.values()), "deferred": len(packed) // KEY_BYTES})
                        history_outcome = "partial"
                        print(REVIEW_MARKER + job.key, flush=True)
                        return EXIT_OK
                    if not packed:
                        for name in dict.fromkeys(scan_steps(dets, phase)):
                            extra = {"yara_coverage": Coverage().summary()} if name == "yara_recognized" else {}
                            report(0)({"phase": "complete", "name": name, "warnings": [], **extra})
                        continue
                eta = ScanEta(["hashes"] if hdb is not None and not preliminary else [], estimate=not preliminary)
                eta.skipped = last_saved
                metrics = ScanMetrics()
                tick = _progress(line, shown_counts, eta, metrics)
                if phase == "recognized":
                    line.show("preliminary: recognized files", force=True)
                try:
                    run_detectors(phase, dets)
                except ScanResourceFailure as exc:
                    if isinstance(fs, WorkerFs):
                        fs._catalog = None
                    # Same evidence handles, rules, input key, case lock and sandbox.
                    diagnostics.event("retry", index_budget=0)
                    job.discard_pending()
                    live.rollback()
                    completed = list(job.state.get("done", []))
                    checklist_plan(hashes_done=preliminary)
                    yara_coverage = job.state.get("yara_coverage")
                    hash_state = {k: job.state[k] for k in hash_fields if k in job.state}
                    counts = Counter(job.state.get("counts", {}))
                    shown_counts = counts.copy()
                    severity = Counter(job.state.get("severity", {}))
                    errors = list(job.state.get("warnings", []))
                    cursor = job.state.get("cursor")
                    last_saved = cursor[0] if cursor else 0
                    file_resumes = read_file_resumes()
                    pending_counts.clear()
                    pending_severity.clear()
                    stage_warnings.clear()
                    dets = remaining(requested, phase)
                    eta = ScanEta(["hashes"] if hdb is not None and dets and not preliminary else [], estimate=not preliminary)
                    eta.skipped = last_saved
                    metrics = ScanMetrics()
                    tick = _progress(line, shown_counts, eta, metrics)
                    case.audit.append(case.examiner, "scan_retry", a.image,
                                      details={"reason": str(exc)[:300], "index_bytes": 0, "resumed": completed})
                    print(f"warning: {exc}. Retrying once without the RAM index.", file=sys.stderr, flush=True)
                    if dets:
                        run_detectors(phase, dets, streaming=True)
                cursor = None
                last_saved = 0

            if hdb is not None and not preliminary:
                if completed:
                    publish_lane(0)
                    checklist.mark(completed[-1], "done")
                eta, metrics = ScanEta(estimate=False), ScanMetrics()
                tick = _progress(line, shown_counts, eta, metrics)
                tick("hashes", force=True)
                checklist.mark("hashes", "active")
                scope = Scope.of(a.image, part.index, getattr(a, "volume", 0), scope_view(a))
                fused_in_progress = True
                resume_digest_history()
                known = record_hashes_resumable(job, scope, fs, hdb, store("hashes"), errors,
                                                report(0), save_hash, on_classification=remember_digest)
                fused_in_progress = False
                digest_run = hash_state.get("fused_run")
                if not isinstance(digest_run, str) or hash_state.get("hash_done") is not True:
                    raise ValueError("the scan did not confirm its saved SHA-256 history")
                require_valid_digests(digest_run)
                checklist.mark("hashes", "processed")
            if preliminary:
                if completed != groups:
                    raise ValueError("preliminary scan did not confirm every detector phase")
                check_priority_inputs()
            if deep and [fingerprint(m) for m in members] != source[1]:
                raise ValueError("evidence changed during DEEP SEARCH; no complete result")
            fs_type = fs.fs_type if fs.fs_type != "unknown" else scan_fs_type
            coverage = {"known_files": known} if hdb is not None else {}
            if deep:
                coverage.update(deep_search=True, deep_standard_covered=list(covered_by_standard))
            if preliminary_info is not None:
                coverage["preliminary_scan"] = {key: preliminary_info[key] for key in ("deferred", "limit_exceeded")}
            if yara_coverage is not None:
                coverage["yara_coverage"] = yara_coverage
            if skipped:
                errors.append("ClamAV was skipped after its setup check failed; those files were not checked by ClamAV")
                coverage.update(skipped)
            counts.update(pending_counts.pop(0, {}))
            severity.update(pending_severity.pop(0, {}))
            if isinstance(fs, WorkerFs) and fs._scan_blocks is not None:
                for start, length in sorted(fs._scan_blocks.unreadable):
                    errors.append(f"Logical image read failed after retry at offset {start}, length {length} bytes")
            final = {"run_id": run_id, "rules_pending": pack is not None, "warnings": errors,
                     "result": _disk_summary(fs_type, counts, severity, errors, coverage)}
            if review_resume is not None:
                final["nsrl_review"] = True
                final["hash_policy"] = FUSED_HASH_POLICY
            if pack is None:
                checklist.mark("finalize", "active")
            final["timing"] = checklist.timing()
            file_history_buffer.drain(force=True)
            job.publish(finalization=final)
            if completed:
                checklist.mark(completed[-1], "done")
            if hdb is not None and not preliminary:
                checklist.mark("hashes", "done")
            finalizing = True
        if pack is not None:
            from analizator.commands_windows import apply_rules

            checklist.mark("evtx_rules", "active", process_slots=1)
            applied = (apply_rules(case, pack, a.evtx_rules, on_hit=live.hit) if live.prefix
                       else apply_rules(case, pack, a.evtx_rules))
            checklist.mark("evtx_rules", "done")
            counts["evtx_rules"] += applied["stored"]
            coverage["evtx_ruleset"] = applied["ruleset"]
            coverage["evtx_rule_skips"] = {"schema": applied["skipped_categories_schema"],
                                          "categories": applied["skipped_categories"]}
            severity.update(applied["by_severity"])
            if applied["skipped"]:
                errors.append(f"EVTX rules skipped: {applied['skipped']}")
            if applied.get("malformed_records"):
                errors.append(f"EVTX rules: {applied['malformed_records']} malformed records not checked")
            missing = applied.get("missing_source_values")
            if missing:
                coverage["missing_source_values"] = missing
                errors.append(f"EVTX rules with missing source values: {len(missing)}")
        if pack is not None:
            final["result"] = _disk_summary(fs_type, counts, severity, errors, coverage)
            final["rules_pending"] = False
            checklist.mark("finalize", "active")
            final["timing"] = checklist.timing()
            job.save_finalization(final)
        final["timing"] = checklist.timing(finished="finalize")
        _audit_disk_done(case, a.image, final, replay=False)
        job.clear_finalization()
        checklist.mark("finalize", "done")
        history_outcome = final["result"]["status"]
    except KeyboardInterrupt:
        history_outcome = "cancelled"
        if run_id is not None and not finalizing:
            warnings = recorded_warnings([*errors, "Scan stopped by the examiner before completion."])
            case.audit.append(case.examiner, "scan_cancelled", a.image, details={
                "run_id": run_id, "status": "cancelled", "errors": len(warnings), "warning_details": warnings,
            })
        raise
    except Exception as exc:
        if not finalizing:
            warnings = recorded_warnings([*errors, str(exc)])
            case.audit.append(case.examiner, "scan_failed", a.image, details={
                "run_id": run_id, "status": "failed", "error": warnings[-1][:300],
                "errors": len(warnings), "warning_details": warnings,
            })
        raise
    finally:
        if file_history_buffer is not None:
            assert run_id is not None
            if fused_in_progress:
                file_history_buffer.db.rollback()
            with file_history_buffer.db:
                file_history_buffer.drain(force=True)
                file_scan_history.finish(file_history_buffer.db, run_id, history_outcome)
        line.close()
        if hdb is not None:
            hdb.close()
        case.close()
    return _print_disk_summary(a, final["result"], errors)


def cmd_file_history(a: argparse.Namespace) -> int:
    from analizator.casedb import CaseDB
    from analizator.file_scan_history import file_history, sources

    db = CaseDB(str(Path(a.case) / "case.db"), readonly=True)
    try:
        scopes = [a.source_id] if a.source_id is not None else sources(db._db, a.path)
        if a.before is not None and len(scopes) != 1:
            raise ValueError("--before requires one exact history source; use --source-id")
        rows = [r for source in scopes for r in file_history(db._db, source_id=source, path=a.path,
                                                              limit=a.limit, before=a.before)]
    finally:
        db.close()
    print(json.dumps({"history": rows}, ensure_ascii=True, indent=2))
    return 0


def _sum_yara_coverage(first: dict[str, int | str], second: dict[str, int | str]) -> dict[str, int | str]:
    first = validate_coverage(first)
    combined = dict(first)
    for name in Coverage.__dataclass_fields__:
        combined[name] = int(first[name]) + int(second[name])
    return validate_coverage(combined)


def _print_disk_summary(a: argparse.Namespace, out: dict[str, Any], errors: list[str]) -> int:
    warnings = out["errors"]
    if a.json:
        print(json.dumps(out, indent=2))
    else:
        counts = out["artifacts"]
        print(f"fs_type={out['fs_type']} artifacts={sum(counts.values())} errors={warnings} status={out['status']}")
        for name, n in sorted(counts.items()):
            print(f"  {name}: {n}")
        if "known_files" in out:
            print(f"known files (NSRL/known-good, hidden by --hide-known): {out['known_files']}")
        if yara := out.get("yara_coverage"):
            print(f"YARA: {yara['files_scanned']} files / {yara['bytes_scanned']} bytes checked "
                  f"(allocated file bytes only); {yara['match_lists_truncated']} match lists truncated")
            print(f"  not checked: {yara['files_skipped_size']} over size limit, "
                  f"{yara['files_read_error']} read errors, {yara['files_engine_error']} engine errors, "
                  f"{yara['files_skipped_empty']} empty, {yara['files_skipped_unallocated']} unallocated file entries")
            print("  no archive member expansion or scan of unallocated space")
        for sev, n in sorted(out["by_severity"].items()):
            print(f"  severity {sev}: {n}")
    _warn(errors)
    return EXIT_PARTIAL if warnings and getattr(a, "fail_on_partial", False) else EXIT_OK


def cmd_timeline(a: argparse.Namespace) -> int:
    case = None
    arts: list[Artifact] = []
    if a.hide_known and not a.case:
        raise ValueError("--hide-known needs --case (a case scanned with --hashdb)")
    if a.case:
        if not (Path(a.case) / "case.db").is_file():
            raise ValueError(f"no case database in {a.case}")
        case = _case(a)
        assert case is not None
        arts = [Artifact(r["module"], r["kind"], r["source_path"], r["timestamp_ns"], r["data"],
                         tuple(r["attack"])) for r in case.db.artifacts()]
    try:
        with opened(a) as (_, fs, part):
            hidden = hidden_paths(a, part)
            entries: list[FileEntry] = []
            errors = fs.walk("/", True, lambda e: None if e.path in hidden else entries.append(e))
            events = tl.build(entries, arts)  # artifacts of known files stay: NSRL also lists hacking tools
        writer = tl.to_csv if a.format == "csv" else tl.to_json
        if a.out:
            with open(a.out, "w" if a.force else "x", encoding="utf-8", newline="", opener=private_opener) as fp:
                writer(events, fp, a.tz)
        else:
            writer(events, structured_stdout(), a.tz)
        if case:
            case.audit.append(case.examiner, "timeline_export", a.image,
                              details={"format": a.format, "events": len(events), "out": a.out,
                                       "known_hidden": len(hidden) if a.hide_known else None,
                                       "sandbox": _sandbox(a), **audit_details(a)})
    finally:
        if case:
            case.close()
    _warn(errors)
    return EXIT_OK
