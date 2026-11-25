"""analizator command line. Exit codes: 0 ok, 1 error, 2 usage, 3 integrity failure."""
import argparse
import sys

from analizator import __version__, commands


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="analizator", description="Read-only DFIR toolkit")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="command")

    case = argparse.ArgumentParser(add_help=False)
    case.add_argument("--case", metavar="DIR", help="case directory (audit log + case database)")
    case.add_argument("--examiner", help="name recorded in the audit log (default: OS user)")
    case.add_argument("--allow-indexing", action="store_true",
                      help="on macOS allow a case directory that Spotlight may index")

    h = sub.add_parser("hash", parents=[case], help="MD5/SHA-1/SHA-256 of a RAW image (read-only)")
    h.add_argument("image")
    h.add_argument("--expect", metavar="HEX", help="expected MD5, SHA-1 or SHA-256; exit 3 on mismatch")
    h.add_argument("--json", action="store_true")
    h.set_defaults(func=commands.cmd_hash)

    pt = sub.add_parser("partitions", parents=[case], help="list GPT/APM/MBR partitions")
    pt.add_argument("image")
    pt.add_argument("--json", action="store_true")
    pt.set_defaults(func=commands.cmd_partitions)

    av = sub.add_parser("audit-verify", help="verify the hash chain of an audit log")
    av.add_argument("file")
    av.add_argument("--json", action="store_true")
    av.set_defaults(func=commands.cmd_audit_verify)

    hi = sub.add_parser("hashdb-import", help="import a hash list into a hash database")
    hi.add_argument("db")
    hi.add_argument("name", help="list name")
    hi.add_argument("file")
    hi.add_argument("--disposition", required=True, choices=["good", "bad", "info"])
    hi.add_argument("--format", default="auto", choices=["auto", "lines", "csv", "nsrl-sqlite"])
    hi.add_argument("--algos", default="sha256,sha1,md5", help="NSRL RDSv3 only: algorithms to import")
    hi.set_defaults(func=commands.cmd_hashdb_import)

    hl = sub.add_parser("hashdb-lookup", help="look up a hash in a hash database")
    hl.add_argument("db")
    hl.add_argument("hash")
    hl.set_defaults(func=commands.cmd_hashdb_lookup)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 0
    try:
        return int(args.func(args))
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
