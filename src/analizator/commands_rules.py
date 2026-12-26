# FILE: src/analizator/commands_rules.py
"""CLI `rules`: list / update / verify / path for downloaded detection content (T-042)."""
import argparse
import contextlib
import json
import sys
from typing import Any

from analizator.rules.catalog import SOURCES, select
from analizator.rules.store import Store, StoreBusy
from analizator.rules.update import summary

EXIT_OK, EXIT_ERR, EXIT_INTEGRITY, EXIT_BUSY = 0, 1, 3, 75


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
    up.add_argument("--installed-only", action="store_true",
                    help="refresh only sources already installed, without installing new sources")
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

    installed_only = getattr(a, "installed_only", False)
    if installed_only and (a.sources or a.all or a.force):
        raise ValueError("--installed-only cannot be combined with source names, --all or --force")
    sources = select(a.sources or None, a.all, [w for w in a.without.split(",") if w])
    store = Store()

    def selected():
        if not installed_only:
            return sources
        have = store.manifest()["sources"]
        return [s for s in sources if isinstance(have.get(s.name), dict) and store.path(s.name).is_dir()]

    if a.dry_run:
        print("\n".join(plan(selected(), store)))
        print("--dry-run: nothing downloaded")
        return EXIT_OK
    # Acquire before selecting: another process may have changed the local manifest.
    with contextlib.ExitStack() as stack:
        try:
            stack.enter_context(store.lease(timeout=0))
        except StoreBusy:
            print("Rules and databases are in use; update deferred.", file=sys.stderr)
            return EXIT_BUSY
        wanted = selected()
        if not wanted:
            print("No selected sources installed; nothing downloaded.")
            return EXIT_OK
        print("\n".join(plan(wanted, store)))
        failed = update(wanted, store, sandbox=not a.unsafe_no_sandbox, force=a.force)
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
