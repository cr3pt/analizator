# FILE: src/analizator/commands_rules.py
"""CLI `rules`: list / update / verify / path for downloaded detection content (T-042)."""
import argparse
import json
from typing import Any

from analizator.rules.catalog import SOURCES, select
from analizator.rules.store import Store
from analizator.rules.update import summary

EXIT_OK, EXIT_ERR, EXIT_INTEGRITY = 0, 1, 3


def add_parser(sub: Any) -> None:
    r = sub.add_parser("rules", help="YARA/Sigma/ATT&CK/NSRL/ClamAV content: the only command that uses the network")
    rs = r.add_subparsers(dest="rules_command", required=True)
    ls = rs.add_parser("list", help="installed sources (with --available: everything that can be fetched)")
    ls.add_argument("--available", action="store_true")
    ls.add_argument("--json", action="store_true")
    ls.set_defaults(func=cmd_list)
    up = rs.add_parser("update", help="download, verify and install sources (everything without names, "
                       "incl. NSRL ~24 GB and ClamAV ~350 MB)")
    up.add_argument("sources", nargs="*", help="source names (see `rules list --available`)")
    up.add_argument("--without", metavar="LIST", default="",
                    help="leave out these sources or kinds, comma-separated (e.g. nsrl,clamav or sigma-all)")
    up.add_argument("--all", action="store_true", help="every source (the default; kept for older scripts)")
    up.add_argument("--force", action="store_true",
                    help="download and rebuild even when the installed copy is intact and the server reports it unchanged")
    up.add_argument("--dry-run", action="store_true", help="show what would be fetched; no network")
    up.add_argument("--unsafe-no-sandbox", action="store_true",
                    help="DANGEROUS: compile downloaded YARA rules / load ClamAV signatures in a worker without the OS sandbox")
    up.set_defaults(func=cmd_update)
    ve = rs.add_parser("verify", help="check installed files against the manifest (SHA-256)")
    ve.add_argument("--json", action="store_true")
    ve.set_defaults(func=cmd_verify)
    pa = rs.add_parser("path", help="print the rules directory (or one source's directory)")
    pa.add_argument("source", nargs="?")
    pa.set_defaults(func=cmd_path)


def cmd_list(a: argparse.Namespace) -> int:
    store = Store()
    have = store.manifest()["sources"]
    if a.available:
        rows: list[dict[str, Any]] = [{"name": s.name, "kind": s.kind, "default": s.default, "size": s.size_hint,
                                       "installed": have.get(s.name, {}).get("version"), "license": s.license,
                                       "url": s.url, "description": s.description} for s in SOURCES]
    else:
        rows = [{"name": n, "kind": e.get("kind"), "version": e.get("version"), "installed_utc": e.get("installed_utc"),
                 "license": e.get("license"), "stats": e.get("stats")} for n, e in sorted(have.items())]
    if a.json:
        print(json.dumps({"dir": str(store.root), "sources": rows}, indent=1))
        return EXIT_OK
    print(f"dir: {store.root}")
    if not rows:
        print("nothing installed; run `analizator rules update`")
    for r in rows:
        if a.available:
            mark = "*" if r["default"] else " "
            print(f"{mark} {r['name']:<22} {r['kind']:<7} {r['size']:<10} {r['installed'] or '-':<12} {r['description']}")
        else:
            stats = summary(r["stats"] or {})
            print(f"{r['name']:<22} {r['kind']:<7} {r['version']:<12} {r['installed_utc']}  {stats}")
    if a.available:
        print("* = in the default set of `rules update` (subtract with --without NAME|KIND)")
    return EXIT_OK


def cmd_update(a: argparse.Namespace) -> int:
    from analizator.rules.update import plan, update

    sources = select(a.sources or None, a.all, [w for w in a.without.split(",") if w])
    store = Store()
    print("\n".join(plan(sources, store)))
    if a.dry_run:
        print("--dry-run: nothing downloaded")
        return EXIT_OK
    failed = update(sources, store, sandbox=not a.unsafe_no_sandbox, force=a.force)
    return EXIT_ERR if failed else EXIT_OK


def cmd_verify(a: argparse.Namespace) -> int:
    store = Store()
    names = sorted(store.manifest()["sources"])
    problems = [p for n in names for p in store.verify(n)]
    if a.json:
        print(json.dumps({"sources": names, "problems": problems}, indent=1))
    else:
        print("\n".join(problems) if problems else f"OK: {len(names)} source(s) match the manifest")
    return EXIT_INTEGRITY if problems else EXIT_OK


def cmd_path(a: argparse.Namespace) -> int:
    store = Store()
    if a.source:
        select([a.source])
    print(store.path(a.source) if a.source else store.root)
    return EXIT_OK
