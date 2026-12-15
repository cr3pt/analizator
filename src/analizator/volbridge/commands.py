# FILE: src/analizator/volbridge/commands.py
# SPDX-License-Identifier: LicenseRef-VSL-1.0 (see LICENSE in this directory)
"""CLI `memory vol DUMP` (T-059e): Volatility 3 plugins, installed separately, run in the worker sandbox.
Without --case rows are printed; with --case they become `volatility/vol_row` artifacts (timeline via the
first datetime column), with the Volatility version and symbol directories in the audit log."""
import argparse
import json
import os
import sys
from typing import Any

from analizator import __version__
from analizator.commands import EXIT_OK, _case
from analizator.commands_fs import _sandbox, _warn
from analizator.contracts.types import Artifact
from analizator.volbridge import locate
from analizator.volbridge.run import DEFAULT_PLUGINS, VolResult, run_volatility
from analizator.worker.gate import require_worker_sandbox


def _plugins(a: argparse.Namespace) -> list[str]:
    if a.plugin:
        return list(dict.fromkeys(a.plugin))
    if not a.os:
        raise ValueError("give --os windows|linux|mac (default plugin set) or --plugin NAME")
    return DEFAULT_PLUGINS[a.os]


def _symbol_dirs(a: argparse.Namespace) -> list[str]:
    dirs = [os.path.abspath(d) for d in a.symbols or []]
    for d in dirs:
        if not os.path.isdir(d):
            raise ValueError(f"--symbols {d}: not a directory")
    return dirs or locate.default_symbol_dirs()


def _print(rows: list[Artifact], res: VolResult) -> None:
    by: dict[str, list[Artifact]] = {}
    for r in rows:
        by.setdefault(str(r.data["plugin"]), []).append(r)
    for s in res.plugins:
        print(f"## {s['plugin']}" + (f"\terror: {s['error']}" if s.get("error") else f"\trows: {s['rows']}"))
        cols = s.get("columns") or []
        if cols:
            print("\t".join(cols))
        for r in by.get(s["plugin"], []):
            cells = r.data["row"]
            assert isinstance(cells, dict)
            pad = "  " * max(0, int(str(r.data["depth"])) - 1)
            print(pad + "\t".join("" if cells.get(c) is None else str(cells.get(c)) for c in cols))


def _audit_details(vol: locate.VolInstall, plugins: list[str], dirs: list[str], a: argparse.Namespace) -> dict[str, Any]:
    return {"volatility": {"version": vol.version, "root": vol.root, "found_by": vol.found_by},
            "plugins": plugins, "symbol_dirs": dirs, "max_rows": a.max_rows, "tool_version": __version__,
            "sandbox": _sandbox(a)}


def cmd_memory_vol(a: argparse.Namespace) -> int:
    plugins, dirs = _plugins(a), _symbol_dirs(a)
    vol = locate.find(a.vol_path)
    require_worker_sandbox()
    if a.unsafe_no_sandbox:
        print("WARNING: --unsafe-no-sandbox: Volatility runs WITHOUT OS isolation", file=sys.stderr)
    path = os.path.abspath(a.dump)
    case = _case(a)
    rows: list[Artifact] = []
    counts: dict[str, int] = {}
    try:
        if case is not None:
            from analizator.commands_memory import _register

            sha = _register(case, path)
            case.audit.append(case.examiner, "volatility_start", path, sha256=sha,
                              details=_audit_details(vol, plugins, dirs, a))

        def sink(art: Artifact) -> None:
            if case is not None:
                case.db.add_artifact(art)
            if art.kind == "vol_row":
                if case is None:
                    rows.append(art)
                counts[str(art.data["plugin"])] = counts.get(str(art.data["plugin"]), 0) + 1

        res = run_volatility(path, vol, plugins, dirs, sink, a.max_rows, not a.unsafe_no_sandbox)
        if case is not None:
            case.audit.append(case.examiner, "volatility_done", path, sha256=sha, details={
                "version": res.info.get("version"), "rows": counts,
                "failed": [s["plugin"] for s in res.plugins if s.get("error")], "errors": len(res.errors)})
    except Exception as exc:
        if case is not None:
            case.audit.append(case.examiner, "volatility_failed", path, details={"error": str(exc)[:300]})
        raise
    finally:
        if case is not None:
            case.close()
    if a.json:
        out: dict[str, Any] = {"volatility": res.info, "plugins": res.plugins, "errors": res.errors[:100]}
        if case is None:
            out["rows"] = [{**r.data, "timestamp_ns": r.timestamp_ns, "attack": list(r.attack)} for r in rows]
        print(json.dumps(out, indent=2, ensure_ascii=False))
    elif case is None:
        _print(rows, res)
    else:
        for s in res.plugins:
            print(f"{s['plugin']}\t{'error: ' + s['error'] if s.get('error') else s['rows']}")
    _warn(res.errors)
    return EXIT_OK


def add_parser(ms: Any, case: argparse.ArgumentParser) -> None:
    vp = ms.add_parser("vol", parents=[case], help="run Volatility 3 plugins (installed separately, VSL 1.0) "
                       "on a dump in the worker sandbox")
    vp.add_argument("dump")
    vp.add_argument("--os", choices=sorted(DEFAULT_PLUGINS), help="default plugin set for this system")
    vp.add_argument("--plugin", action="append", metavar="NAME",
                    help="Volatility plugin, e.g. windows.pslist or linux.bash; repeatable (replaces --os set)")
    vp.add_argument("--symbols", action="append", metavar="DIR",
                    help="ISF symbol directory (windows/, linux/, mac/ or symbol pack zips); repeatable; "
                         f"default <data dir>/{locate.SYMBOLS_DIRNAME} if present")
    vp.add_argument("--vol-path", metavar="DIR", help=f"Volatility 3 install (venv, site-packages or checkout); "
                                                      f"default {locate.PATH_ENV}, this environment, vol on PATH")
    vp.add_argument("--max-rows", type=int, default=100_000, help="row limit per plugin")
    vp.add_argument("--unsafe-no-sandbox", action="store_true",
                    help="DANGEROUS: run Volatility without Landlock/seccomp/Seatbelt")
    vp.add_argument("--json", action="store_true")
    vp.set_defaults(func=cmd_memory_vol)
