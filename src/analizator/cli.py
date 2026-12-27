"""analizator command line. Exit codes: 0 ok, 1 error, 2 usage, 3 integrity failure."""
import argparse
import importlib.util
import os
import sys

from analizator import (
    __version__,
    commands,
    commands_acquire,
    commands_archive_pdf,
    commands_bitlocker,
    commands_case,
    commands_convert,
    commands_correlate,
    commands_export,
    commands_expose,
    commands_fs,
    commands_handoff,
    commands_llm,
    commands_memory,
    commands_recover,
    commands_report,
    commands_rules,
    commands_search,
    commands_sigma,
    commands_unpack,
    commands_vm,
    commands_windows,
    evidence,
    unlock,
)
from analizator.gui import launch


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="analizator", description="Read-only DFIR toolkit")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="command")

    case = argparse.ArgumentParser(add_help=False)
    case.add_argument("--case", metavar="DIR", help="case directory (audit log + case database)")
    case.add_argument("--examiner", help="name recorded in the audit log (default: OS user)")
    case.add_argument("--allow-indexing", action="store_true",
                      help="on macOS allow a case directory that Spotlight may index")

    fsp = argparse.ArgumentParser(add_help=False)
    fsp.add_argument("--partition", type=int, metavar="N",
                     help="partition index from 'partitions' (omit if the image has no partition table)")
    fsp.add_argument("--volume", type=int, default=0, metavar="N",
                     help="APFS volume index inside the container (default 0)")
    fsp.add_argument("--snapshot", metavar="NAME|XID",
                     help="APFS: read the volume as it was in this snapshot (see 'snapshots')")
    fsp.add_argument("--shadow", type=int, metavar="N",
                     help="NTFS: read the volume as it was in Volume Shadow Copy N (see 'shadows')")
    fsp.add_argument("--tz", help="IANA time zone for displayed times (default UTC)")
    fsp.add_argument("--unsafe-no-sandbox", action="store_true",
                     help="DANGEROUS: run evidence parsers without Landlock/seccomp (recorded in the audit log)")
    unlock.add_arguments(fsp)

    artifact = sub.add_parser("export-artifact", parents=[case], help="save a case artifact as JSON")
    artifact.add_argument("id", type=int)
    artifact.add_argument("--out", required=True)
    artifact.set_defaults(func=commands.cmd_export_artifact)

    h = sub.add_parser("hash", parents=[case], help="MD5/SHA-1/SHA-256 of an image (decoded media; read-only)")
    h.add_argument("image")
    h.add_argument("--progress", action="store_true", help="report decoded bytes hashed to stderr")
    h.add_argument("--expect", metavar="HEX", help="expected MD5, SHA-1 or SHA-256; exit 3 on mismatch")
    h.add_argument("--json", action="store_true")
    unlock.add_arguments(h)
    h.set_defaults(func=commands.cmd_hash)

    evidence.register(sub)

    aq = sub.add_parser("acquire", parents=[case], help="RAW image of a device or file (read-only source)")
    aq.add_argument("source", help="block device (Linux /dev/sdX, macOS /dev/rdiskN) or file")
    aq.add_argument("--out", required=True, metavar="FILE", help="new image file (never overwritten)")
    aq.add_argument("--no-verify", action="store_true", help="skip re-hashing the written image")
    aq.add_argument("--format", choices=("raw", "e01"), default="raw", help="raw (default) or e01 (--out X.E01)")
    aq.add_argument("--segment-size", type=int, default=1500, metavar="MiB", help="E01 segment size (default 1500)")
    for name in ("case-number", "evidence-number", "description", "notes"):
        aq.add_argument(f"--{name}", default="", help=f"E01 header: {name.replace('-', ' ')}")
    aq.add_argument("--json", action="store_true")
    aq.set_defaults(func=commands_acquire.cmd_acquire)

    am = sub.add_parser("acquire-memory", parents=[case],
                        help="live RAM of this host to LiME (Linux /proc/kcore, root; not macOS/Windows)")
    am.add_argument("--out", required=True, metavar="FILE.lime", help="new dump file (never overwritten)")
    am.add_argument("--json", action="store_true")
    am.set_defaults(func=commands_acquire.cmd_acquire_memory)

    co = sub.add_parser("collect", parents=[case], help="logical acquisition of a directory (PAX tar + manifest)")
    co.add_argument("source", help="directory on an unlocked, preferably read-only mounted volume")
    co.add_argument("--out", required=True, metavar="FILE.tar", help="new tar file (never overwritten)")
    co.add_argument("--json", action="store_true")
    co.set_defaults(func=commands_acquire.cmd_collect)

    pt = sub.add_parser("partitions", parents=[case], help="list GPT/APM/MBR partitions")
    pt.add_argument("image")
    pt.add_argument("--json", action="store_true")
    unlock.add_arguments(pt)
    pt.set_defaults(func=commands.cmd_partitions)

    sn = sub.add_parser("snapshots", parents=[fsp], help="APFS volumes and their snapshots (own parser)")
    sn.add_argument("image")
    sn.add_argument("--json", action="store_true")
    sn.set_defaults(func=commands_fs.cmd_snapshots)

    vs = sub.add_parser("shadows", parents=[fsp], help="Volume Shadow Copies of an NTFS volume (own parser)")
    vs.add_argument("image")
    vs.add_argument("--json", action="store_true")
    vs.set_defaults(func=commands_fs.cmd_shadows)

    bl = sub.add_parser("bitlocker", parents=[fsp], help="BitLocker metadata and protector Identifiers (no key needed)")
    bl.add_argument("image")
    bl.add_argument("--json", action="store_true")
    bl.set_defaults(func=commands_bitlocker.cmd_bitlocker)

    ls = sub.add_parser("ls", parents=[fsp], help="list files in a filesystem (pytsk3; APFS: libfsapfs-python)")
    ls.add_argument("image")
    ls.add_argument("--path", default="/")
    ls.add_argument("-r", "--recursive", action="store_true")
    ls.add_argument("--json", action="store_true", help="one JSON object per line")
    ls.add_argument("--case", metavar="DIR", help="case to read known files from (with --hide-known; read-only)")
    ls.add_argument("--hide-known", action="store_true",
                    help="hide files a `scan --hashdb` found only on known-good lists (NSRL)")
    ls.set_defaults(func=commands_fs.cmd_ls)

    sc = sub.add_parser("scan", parents=[case, fsp], help="run detectors, store artifacts in the case")
    sc.add_argument("image")
    sc.add_argument("--hashdb", metavar="DB", help="hash database from hashdb-import, or 'installed' (NSRL from `rules update`)")
    sc.add_argument("--preliminary", action="store_true",
                    help="match the hash database first; then scan unrecognized files before recognized files")
    sc.add_argument("--no-signatures", action="store_true")
    sc.add_argument("--no-launchd", action="store_true")
    sc.add_argument("--no-quarantine", action="store_true", help="skip quarantine xattrs and events DB")
    sc.add_argument("--no-tcc", action="store_true", help="skip TCC.db privacy permissions")
    sc.add_argument("--no-dsstore", action="store_true", help="skip Finder .DS_Store file names")
    sc.add_argument("--no-macho", action="store_true", help="skip Mach-O code-signing checks")
    sc.add_argument("--no-profiles", action="store_true", help="skip configuration profiles / MDM")
    sc.add_argument("--no-btm", action="store_true", help="skip login/background items and Recent Items")
    sc.add_argument("--no-system", action="store_true", help="skip install history and loginwindow/firewall")
    sc.add_argument("--no-fsevents", action="store_true", help="skip .fseventsd records (can be millions)")
    sc.add_argument("--no-knowledgec", action="store_true", help="skip knowledgeC.db usage events")
    sc.add_argument("--no-biome", action="store_true", help="skip Biome (SEGB) stream records")
    sc.add_argument("--no-unifiedlog", action="store_true",
                    help="skip Unified Logs (.tracev3; up to 500k events per scan)")
    sc.add_argument("--no-browsers", action="store_true",
                    help="skip browser history and downloads (Safari, Chromium family, Firefox)")
    sc.add_argument("--no-messages", action="store_true", help="skip iMessage/SMS (chat.db)")
    sc.add_argument("--no-notes", action="store_true", help="skip Apple Notes (NoteStore.sqlite)")
    sc.add_argument("--no-keychain", action="store_true", help="skip keychain item metadata (never secrets)")
    sc.add_argument("--no-spotlight", action="store_true", help="skip Spotlight store.db (can be millions of items)")
    sc.add_argument("--no-authlog", action="store_true", help="skip auth.log/secure and macOS system.log (ssh, sudo, su)")
    sc.add_argument("--no-journal", action="store_true", help="skip systemd journal files")
    sc.add_argument("--no-shellhistory", action="store_true", help="skip bash/zsh history")
    sc.add_argument("--no-cron", action="store_true", help="skip crontabs")
    sc.add_argument("--no-trash", action="store_true", help="skip Trash items and Put Back locations")
    sc.add_argument("--no-mft", action="store_true",
                    help="skip NTFS $MFT (volume summary, deleted records, timestomping)")
    sc.add_argument("--no-usnjrnl", action="store_true", help="skip NTFS USN journal $UsnJrnl:$J (can be millions)")
    sc.add_argument("--no-logfile", action="store_true", help="skip NTFS $LogFile (file names in log records)")
    sc.add_argument("--no-recyclebin", action="store_true", help="skip Windows Recycle Bin $I files")
    sc.add_argument("--no-pagefile", action="store_true",
                    help="skip pagefile.sys/swapfile.sys strings and PE headers (reads the whole file)")
    sc.add_argument("--no-ntfsindex", action="store_true",
                    help="skip NTFS view indexes ($ObjId, $Reparse, $Quota, $Secure:$SII/$SDH) and their slack")
    sc.add_argument("--no-webstorage", action="store_true",
                    help="skip Local/Session Storage and IndexedDB of Chromium browsers and Electron apps (LevelDB)")
    sc.add_argument("--no-mail", action="store_true",
                    help="skip finding mail stores (PST/OST, mbox, folders of .eml/.emlx/.msg) for the Mail tab")
    sc.add_argument("--no-apfsmeta", action="store_true",
                    help="skip APFS clones, sparse files and firmlinks (own parser over the volume's file-system tree)")
    sc.add_argument("--no-mysql", action="store_true",
                    help="skip MySQL/MariaDB binary and text logs, server UUID and mysql.ibd account metadata")
    sc.add_argument("--no-winactivity", action="store_true", help="skip Shimcache, Amcache and SRUM")
    sc.add_argument("--evtx-rules", metavar="PACK", help="apply builtin or a rules path to case EVTX after scan")
    sc.add_argument("--no-evtx", action="store_true",
                    help="skip Windows Event Logs (*.evtx: every record, also recovered ones; can be millions)")
    sc.add_argument("--no-syslog", action="store_true",
                    help="skip syslog/messages/kern.log/daemon.log/cron/mail and macOS system.log lines (every line)")
    sc.add_argument("--no-logins", action="store_true", help="skip wtmp/btmp/utmp login records and lastlog")
    sc.add_argument("--no-packages", action="store_true",
                    help="skip dpkg, apt history, yum/dnf and macOS install.log package events")
    sc.add_argument("--no-minidump", action="store_true",
                    help="skip process minidumps (MDMP: WER, procdump, LSASS dumps = T1003.001)")
    sc.add_argument("--no-ransomware", action="store_true",
                    help="skip ransomware impact heuristics (ransom notes and matching renamed files)")
    sc.add_argument("--yara", metavar="RULES", help="YARA rules file or directory (*.yar, *.yara; needs yara-x), or 'installed[:SOURCE]' "
                         "(compiled by `rules update`)")
    sc.add_argument("--clamav", metavar="DB", help="scan file contents with ClamAV (host's libclamav, in the "
                    "sandboxed worker): signature directory, 'installed' (`rules update clamav`) or 'system' "
                    "(the host's freshclam directory)")
    sc.add_argument("--gui-clamav-preflight", help=argparse.SUPPRESS)
    sc.add_argument("--gui-clamav-skipped", action="store_true", help=argparse.SUPPRESS)
    sc.add_argument("--clamav-max-size", type=int, metavar="MB", default=100,
                    help="ClamAV: skip files larger than MB (default 100, like clamscan)")
    sc.add_argument("--json", action="store_true")
    sc.add_argument("--rescan", action="store_true", help="start over, keeping existing case artifacts")
    sc.add_argument("--progress", action="store_true", help="print progress lines on stderr (used by the GUI)")
    sc.set_defaults(func=commands_fs.cmd_scan)

    tm = sub.add_parser("timeline", parents=[case, fsp], help="MACB + artifact timeline (CSV/JSON)")
    tm.add_argument("image")
    tm.add_argument("--format", choices=["csv", "json"], default="csv")
    tm.add_argument("--out", metavar="FILE", help="output file (default: stdout)")
    tm.add_argument("--force", action="store_true", help="overwrite --out if it exists")
    tm.add_argument("--hide-known", action="store_true",
                    help="leave out filesystem events of files a `scan --hashdb` found only on known-good lists (NSRL)")
    tm.set_defaults(func=commands_fs.cmd_timeline)

    se = sub.add_parser("search", parents=[case, fsp], help="full-text / regex search in file contents")
    se.add_argument("image")
    se.add_argument("--text", action="append", metavar="STRING", help="literal text (UTF-8 and UTF-16LE); repeatable")
    se.add_argument("--regex", action="append", metavar="RE", help="Python regex over raw bytes; repeatable")
    se.add_argument("-i", "--ignore-case", action="store_true", help="ASCII case-insensitive")
    se.add_argument("--path", default="/", help="search under this directory (default /)")
    se.add_argument("--max-hits", type=int, default=10_000)
    se.add_argument("--max-size", type=int, default=1 << 30, help="skip larger files (bytes)")
    se.add_argument("--json", action="store_true")
    se.set_defaults(func=commands_search.cmd_search)
    commands_recover.add_parser(sub, [case, fsp])
    commands_export.add_parser(sub, [case, fsp])
    commands_convert.add_parser(sub, [case, fsp])
    commands_expose.add_parser(sub, [case, fsp])
    commands_unpack.add_parser(sub, [case])
    commands_archive_pdf.add_parser(sub)
    commands_vm.add_parser(sub)
    commands_memory.add_parser(sub, case, fsp)

    commands_case.add_parsers(sub, case)

    gu = sub.add_parser("gui", help="graphical viewer (needs PySide6; read-only)")
    gu.add_argument("image", nargs="?")
    gu.add_argument("--case", metavar="DIR", help="existing case directory whose artifacts to show")
    gu.add_argument("--saved-results", action="store_true", help="open case without loading its evidence")
    gu.add_argument("--tz", help="IANA time zone for displayed times (default UTC)")
    gu.set_defaults(func=launch.cmd_gui)

    rp = sub.add_parser("report", parents=[case], help="HTML, PDF or JSON report of a case (offline, no browser)")
    rp.add_argument("--out", required=True, metavar="FILE", help="output .html, .pdf or .json file")
    rp.add_argument("--force", action="store_true", help="overwrite --out if it exists")
    rp.add_argument("--tz", help="IANA time zone for displayed times (default UTC)")
    rp.add_argument("--max-rows", type=int, default=10_000, help="artifact rows in the report")
    rp.add_argument("--format", choices=("html", "pdf", "json"), help="default: infer from --out extension, else HTML")
    rp.add_argument("--include-llm", action="store_true",
                    help="add the stored LLM assistant answers, marked as generated text (not evidence)")
    rp.set_defaults(func=commands_report.cmd_report)

    sg = sub.add_parser("sigma", parents=[case], help="export medium/high findings as Sigma rules (YAML)")
    sg.add_argument("--out", required=True, metavar="FILE", help="output .yml file")
    sg.add_argument("--force", action="store_true", help="overwrite --out if it exists")
    sg.set_defaults(func=commands_report.cmd_sigma)

    wr = sub.add_parser("windows-records", parents=[fsp], help="read or search in-image EVTX, REGF, ESE or MFT")
    wr.add_argument("image")
    wr.add_argument("--path", required=True, help="absolute file path inside the image")
    wr.add_argument("--query", default="", help="case-insensitive substring in a record field")
    wr.add_argument("--regex", action="store_true", help="interpret query as a regular expression")
    wr.add_argument("--limit", type=int, default=10000)
    wr.set_defaults(func=commands_windows.cmd_records)

    er = sub.add_parser("evtx-rules", parents=[case], help="apply native rules directly to scanned EVTX")
    er.add_argument("--rules", default="builtin", help="builtin, YAML/JSON rule file or directory")
    er.add_argument("--show-skipped", action="store_true")
    er.set_defaults(func=commands_windows.cmd_evtx_rules)
    for command in (sc, er):
        command.add_argument("--fail-on-partial", action="store_true",
                             help="exit 4 after saving results if warnings or incomplete rule coverage were reported")

    imp = sub.add_parser("import-detections", parents=[case], help="import external JSON detections")
    imp.add_argument("--engine", required=True, choices=["hayabusa", "chainsaw", "zircolite"])
    imp.add_argument("--input", required=True, help="JSON array or JSONL file")
    imp.add_argument("--json", action="store_true")
    imp.add_argument("--preview", action="store_true", help="preview links and skips without writing to the case")
    imp.set_defaults(func=commands_correlate.cmd_import_detections)

    rematch = sub.add_parser("rematch-detections", parents=[case], help="link previously unlinked detections to EVTX")
    rematch.add_argument("--json", action="store_true")
    rematch.set_defaults(func=commands_correlate.cmd_rematch_detections)

    cr = sub.add_parser("correlate", parents=[case], help="correlate Windows network logons in a case")
    cr.add_argument("--window", type=int, default=300, help="rolling window in seconds (default 300)")
    cr.add_argument("--threshold", type=int, default=5, help="failed attempts or distinct accounts (default 5)")
    cr.add_argument("--out", help="create an offline HTML graph of logons")
    cr.add_argument("--json", action="store_true")
    cr.set_defaults(func=commands_correlate.cmd_correlate)

    sm = sub.add_parser("sigma-match", parents=[case],
                        help="apply Sigma rules to the case's artifacts (shell history, cron, auth logs, journal)")
    sm.add_argument("--rules", default="installed", metavar="SRC",
                    help="'installed[:sigma-core|sigma-all]' (`rules update`) or a directory of .yml rules")
    sm.add_argument("--min-level", choices=("informational", "low", "medium", "high", "critical"),
                    default="low", help="ignore rules below this level (default: low)")
    sm.add_argument("--show-skipped", action="store_true", help="list rules skipped as unsupported (--json)")
    sm.add_argument("--json", action="store_true")
    sm.set_defaults(func=commands_sigma.cmd_sigma_match)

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
    commands_handoff.add_parser(sub)
    commands_rules.add_parser(sub)
    commands_llm.add_parser(sub, case)
    for target in (p, sc, gu):
        target.add_argument("-v", "--verbose", action="store_true", default=argparse.SUPPRESS,
                            help="show diagnostic events on stderr")
        target.add_argument("--log-file", metavar="FILE", default=argparse.SUPPRESS,
                            help="stream diagnostics to a new private file")
    return p


def _wants_gui(argv: list[str] | None) -> bool:
    """Bare `analizator` (no arguments) opens the GUI when PySide6 and a display are available."""
    if argv is not None or len(sys.argv) > 1:
        return False
    if sys.platform.startswith("linux") and not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return False
    return importlib.util.find_spec("PySide6") is not None


def _resolve_gui_paths(args: argparse.Namespace, base: str) -> None:
    """Resolve relative host paths without changing cwd, rule selectors or evidence paths."""
    from analizator.rules.clamav import SYSTEM
    from analizator.rules.installed import is_keyword

    for field in ("case", "image", "archive", "input", "file", "dump", "source", "out", "bek",
                  "hashdb", "yara", "clamav", "rules"):
        value = getattr(args, field, None)
        if not isinstance(value, str) or not value or os.path.isabs(value):
            continue
        if args.command == "evtx-rules" and field == "rules" and value == "builtin":
            continue
        if field in ("hashdb", "yara", "clamav", "rules") and is_keyword(value):
            continue
        if field == "clamav" and value == SYSTEM:
            continue
        if field == "source" and args.command == "rules":  # rules path NAME
            continue
        setattr(args, field, os.path.join(base, value))


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    if _wants_gui(argv):
        argv = ["gui"]
    args = parser.parse_args(argv)
    base = os.environ.pop("ANALIZATOR_GUI_BASE", None)
    if base and sys.flags.isolated and os.path.isabs(base):
        _resolve_gui_paths(args, base)
    if not getattr(args, "func", None):
        parser.print_help()
        return 0
    try:
        if getattr(args, "out", None) and args.func is not commands_unpack.cmd_unpack:
            from analizator.private_output import check_destination

            check_destination(args.out, getattr(args, "allow_indexing", False))
        from analizator import diagnostics

        with diagnostics.session(args.command, getattr(args, "verbose", False), getattr(args, "log_file", None),
                                 getattr(args, "allow_indexing", False)):
            code = int(args.func(args))
            diagnostics.event("finish", code=code)
            return code
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"error: {commands_fs.printable(str(exc))}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
