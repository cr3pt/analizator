# FILE: src/analizator/commands_memory.py
"""CLI `memory info|scan` (T-059): memory dumps (RAW/.mem/.vmem, LiME, ELF core, Windows crash dumps)."""
import argparse
import json
import os
import sys
from collections.abc import Callable
from typing import Any

from analizator import __version__
from analizator.cli_output import print_row, printable
from analizator.commands import EXIT_OK, _case
from analizator.commands_fs import _evidence_sha, _sandbox, _warn, _yara
from analizator.commands_search import patterns
from analizator.contracts.types import Artifact, ImageInfo
from analizator.hashing import MEMORY_FILE, hash_image
from analizator.imageio.raw import RawImage
from analizator.memory.parallel import plan_scan, scan_parallel
from analizator.memory.run import run_memory
from analizator.progress_line import ProgressLine
from analizator.rules.installed import use_lease
from analizator.scan_eta import LinearEta
from analizator.scan_resume import checkpoint, fingerprint
from analizator.worker.gate import require_worker_sandbox


def _sandboxed(a: argparse.Namespace) -> bool:
    if a.unsafe_no_sandbox:
        print("WARNING: --unsafe-no-sandbox: the dump is parsed WITHOUT OS isolation", file=sys.stderr)
    return not a.unsafe_no_sandbox


def _print_info(info: dict[str, Any]) -> None:
    print(f"format\t{info['format']}\nfile_size\t{info['file_size']}\nruns\t{info['runs']}\n"
          f"mapped_bytes\t{info['mapped_bytes']}\nmax_address\t{info['max_address']:#x}")
    for k, v in (info.get("meta") or {}).items():
        if k == "module_list":
            continue
        print_row(k, json.dumps(v, ensure_ascii=False) if isinstance(v, dict | list) else v)
    for w in info.get("warnings") or []:
        print(f"warning: {printable(str(w))}", file=sys.stderr)


def cmd_memory_info(a: argparse.Namespace) -> int:
    info, errors = run_memory(a.dump, {"op": "info"}, sandbox=_sandboxed(a))
    if a.json:
        print(json.dumps(info, indent=2, ensure_ascii=False))
    else:
        _print_info(info)
    _warn(errors)
    return EXIT_OK


def _progress(line: ProgressLine) -> Callable[[int, int], None]:
    eta = LinearEta()

    def show(done: int, total: int) -> None:
        tail = eta.status(done, total)
        line.show(f"{done / 2**30:.2f} of {total / 2**30:.2f} GiB" + (f" {tail}" if tail else ""))

    return show


def _register(case: Any, path: str) -> str:
    """SHA-256 of the dump as registered in the case; hashed (plain reads) and added when new."""
    sha = _evidence_sha(case, path)
    if sha is not None:
        return sha
    with RawImage(path) as img:
        d = hash_image(img)
        case.db.add_evidence(ImageInfo(path, d.size, "memory", 4096), d)
    case.audit.append(case.examiner, "hash_done", path, sha256=d.sha256,
                      details={"md5": d.md5, "sha1": d.sha1, "size": d.size, "format": "memory",
                               "digest_scope": MEMORY_FILE})
    return d.sha256


def _dump_artifact(path: str, info: dict[str, Any]) -> Artifact:
    """One artifact describing the dump; a crash dump's system time (minidump: dump time) puts it on the
    timeline; an LSASS minidump is a high-severity finding."""
    meta = info.get("meta") or {}
    t = meta.get("system_time_ns") or meta.get("dump_time_ns")
    lsass = meta.get("lsass") is True
    return Artifact("memory", "memory_dump", path, t if type(t) is int else None,
                    {"severity": "high" if lsass else "info", **{k: info[k] for k in ("format", "file_size", "runs", "mapped_bytes",
                                                                "max_address", "meta", "warnings")}},
                    ("T1003.001",) if lsass else ())


def cmd_memory_scan(a: argparse.Namespace) -> int:
    with use_lease(getattr(a, "yara", None)):
        return _cmd_memory_scan(a)


def _cmd_memory_scan(a: argparse.Namespace) -> int:
    if not a.case:
        raise ValueError("--case is required for memory scan")
    specs = patterns(a) if (a.text or a.regex) else []
    rules = _yara(a.yara)  # before the case: a bad rule set creates nothing
    require_worker_sandbox()
    path = os.path.abspath(a.dump)
    case = _case(a)
    assert case is not None
    counts: dict[str, int] = {}
    try:
        plan = plan_scan(os.path.getsize(path))
        sha = _register(case, path)
        params = {"op": "scan", "patterns": specs or None, "banners": not a.no_banners, "max_hits": a.max_hits,
                  "carve": not a.no_carve}
        sandbox = _sandboxed(a)
        inputs = [path, fingerprint(path), sha, params, rules[1] if rules else None, sandbox]
        rescan = getattr(a, "rescan", False)
        with checkpoint(case, "memory", inputs, rescan=rescan) as job:
            counts.update(job.state.get("counts", {}))
            case.audit.append(case.examiner, "memory_scan_start", path, sha256=sha, details={
                "patterns": specs, "banners": not a.no_banners, "carve": not a.no_carve, "max_hits": a.max_hits,
                "threads": plan.threads, "worker_budget": plan.budget,
                "tool_version": __version__, "rescan": rescan, "resume_bytes": job.state.get("done", 0),
                "sandbox": _sandbox(a), **({"yara": {"path": rules[3], "sha256": rules[1], "files": rules[2]}}
                                           if rules else {})})

            def sink(art: Artifact) -> None:
                job.stage(art)
                counts[art.kind] = counts.get(art.kind, 0) + 1

            line = ProgressLine(a.progress)
            try:
                line.show(f"{plan.threads} × {plan.share(0) / 2**20:.0f} MiB RAM limit", force=True)
                blob = rules[0] if rules else None
                if plan.threads > 1:
                    info, errors = scan_parallel(path, params, sink, _progress(line), sandbox, blob,
                                                 job=job, counts=counts, plan=plan)
                else:
                    info, errors = run_memory(path, params, sink, _progress(line), sandbox, blob,
                                              job=job, counts=counts, memory_bytes=plan.share(0))
            finally:
                line.close()
            job.stage(_dump_artifact(path, info))
            job.publish()
        case.audit.append(case.examiner, "memory_scan_done", path, sha256=sha,
                          details={"format": info["format"], "counts": counts, "errors": len(errors)})
    except Exception as exc:
        case.audit.append(case.examiner, "memory_scan_failed", path, details={"error": str(exc)[:300]})
        raise
    finally:
        case.close()
    if a.json:
        print(json.dumps({"info": info, "counts": counts, "errors": errors[:100]}, indent=2, ensure_ascii=False))
    else:
        _print_info(info)
        for k, n in sorted(counts.items()):
            print(f"{k}\t{n}")
    _warn(errors)
    return EXIT_OK


def cmd_memory_export(a: argparse.Namespace) -> int:
    from analizator.memory.export import export_findings, export_match

    case = _case(a)
    if case is None:
        raise ValueError("--case is required for memory export")
    try:
        if a.match is None:
            export_findings(case, a.dump, a.out)
        else:
            export_match(case, a.match, a.dump, a.out)
        return EXIT_OK
    finally:
        case.close()


def add_parser(sub: Any, case: argparse.ArgumentParser, fsp: argparse.ArgumentParser) -> None:
    mp = sub.add_parser("memory", help="memory dumps: RAW/.mem/.vmem, LiME, ELF core, Windows crash dumps, process minidumps")
    ms = mp.add_subparsers(dest="memory_command", required=True)
    export = ms.add_parser("export", parents=[case], help="all dump findings as JSON or one exact hit as bytes")
    export.add_argument("dump")
    export.add_argument("--out", required=True)
    export.add_argument("--match", type=int, help="artifact ID of exact memory hit to export in binary")
    export.set_defaults(func=cmd_memory_export)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("dump")
    common.add_argument("--unsafe-no-sandbox", action="store_true",
                        help="DANGEROUS: parse the dump without Landlock/seccomp")
    common.add_argument("--json", action="store_true")
    mi = ms.add_parser("info", parents=[common], help="format, memory runs and header metadata of a dump")
    mi.set_defaults(func=cmd_memory_info)
    sc = ms.add_parser("scan", parents=[case, common],
                       help="search physical memory (text/regex, YARA, kernel banners); hits go to the case")
    sc.add_argument("--text", action="append", metavar="STRING", help="literal text (UTF-8 and UTF-16LE); repeatable")
    sc.add_argument("--regex", action="append", metavar="RE", help="Python regex over raw bytes; repeatable")
    sc.add_argument("-i", "--ignore-case", action="store_true", help="ASCII case-insensitive")
    sc.add_argument("--yara", metavar="PATH|installed", help="YARA rules (file, folder or `installed`)")
    sc.add_argument("--no-banners", action="store_true", help="do not look for kernel version banners")
    sc.add_argument("--no-carve", action="store_true",
                    help="skip URLs, e-mails, endpoints, command lines, shell history, PE/ELF/Mach-O and hive headers")
    sc.add_argument("--max-hits", type=int, default=10_000, help="limit of text/regex and YARA hits")
    sc.add_argument("--rescan", action="store_true", help="start over, keeping existing case artifacts")
    sc.add_argument("--progress", action="store_true", help="progress lines on stderr")
    sc.set_defaults(func=cmd_memory_scan)
    from analizator import commands_memory_link

    commands_memory_link.add_parser(ms, case, fsp)
    from analizator.volbridge import (
        commands as vol_commands,  # VSL 1.0 module, Volatility installed separately
    )

    vol_commands.add_parser(ms, case)
