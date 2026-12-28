# FILE: src/analizator/preview/ntfs_pages.py
"""Paged previews of the big NTFS metadata files: $MFT, $UsnJrnl:$J, $LogFile (T-052f)."""
from collections.abc import Iterator
from typing import Any

from analizator.artifacts.ntfs_record import attr_flags, record_size, ref_split
from analizator.plugins.standard import ntfs_logfile, ntfs_mft, ntfs_usn
from analizator.preview import blocks
from analizator.preview.blocks import Block
from analizator.preview.plugin import Options, Source
from analizator.timeutil import to_iso

MFT_PAGE = 1000  # records
USN_WINDOW = 4 << 20  # bytes of $J per page
LOG_WINDOW = 2 << 20  # bytes of $LogFile per page
USN_ROWS = 5000


def _iso(ns: int | None) -> str | None:
    return to_iso(ns) if ns is not None else None


def mft(src: Source, opts: Options) -> Iterator[Block]:
    rs = record_size(src.read(0, 64))
    total = src.size // rs
    pages = max(1, -(-total // MFT_PAGE))
    page = min(opts.page, pages - 1)
    errors: list[str] = []
    rows: list[list[Any]] = []
    found: list[dict[str, str]] = []
    for idx, rec in ntfs_mft.iter_records(src.read, src.size, errors, page * MFT_PAGE, (page + 1) * MFT_PAGE):
        if rec is None:
            continue
        fn = rec.best_name()
        si = rec.si or {}
        main = next((s for s in rec.streams if not s.name), None)
        rows.append([idx, rec.sequence, "yes" if rec.in_use else "DELETED", "dir" if rec.is_dir else "file",
                     fn.name if fn else None, ref_split(fn.parent)[0] if fn else None,
                     main.size if main else None, ",".join(s.name for s in rec.streams if s.name),
                     _iso(si.get("b")), _iso(si.get("m")), _iso(si.get("c")), _iso(si.get("a")),
                     _iso(fn.times.get("b")) if fn else None, _iso(fn.times.get("m")) if fn else None,
                     ",".join(attr_flags(rec.si_flags)), rec.base and ref_split(rec.base)[0] or None])
        if rec.in_use and idx >= ntfs_mft.FIRST_USER and (why := ntfs_mft.timestomp(rec)):
            found.append(blocks.finding("medium" if "si_created_before_fn_created" in why else "low",
                                        "timestomp", ", ".join(why), f"record {idx} {fn.name if fn else ''}"))
    yield blocks.properties("$MFT", [("record size", rs), ("records", total), ("page records", len(rows))])
    yield blocks.nav(page, pages, f"records {page * MFT_PAGE}-{min(total, (page + 1) * MFT_PAGE) - 1}")
    if found:
        yield blocks.findings("Findings on this page", found)
    yield blocks.table("FILE records", ["record", "seq", "in use", "type", "name", "parent", "size", "streams",
                                        "SI created", "SI modified", "SI MFT changed", "SI accessed",
                                        "FN created", "FN modified", "attributes", "base record"], rows)
    if errors:
        yield blocks.text("Errors", "\n".join(errors[:200]))


def usn(src: Source, opts: Options) -> Iterator[Block]:
    start = ntfs_usn.first_data(src.read, src.size)
    pages = max(1, -(-(src.size - start) // USN_WINDOW))
    page = min(opts.page, pages - 1)
    off = start + page * USN_WINDOW
    rows = [[r.usn, _iso(r.timestamp_ns), r.name, ",".join(r.reasons()), ntfs_usn.file_number(r.file_ref),
             ntfs_usn.file_number(r.parent_ref), ",".join(attr_flags(r.attributes)), r.version, r.offset]
            for r in ntfs_usn.iter_usn(src.read, min(src.size, off + USN_WINDOW), off, USN_ROWS)]
    yield blocks.properties("USN change journal ($UsnJrnl:$J)", [
        ("stream size", src.size), ("sparse head (released) bytes", start), ("records on this page", len(rows)),
        ("note", "parent paths are resolved in the scan (detector usnjrnl), not in this view")])
    yield blocks.nav(page, pages, f"bytes {off}-{min(src.size, off + USN_WINDOW) - 1}")
    yield blocks.table("USN records", ["USN", "time (UTC)", "name", "reasons", "file record", "parent record",
                                       "attributes", "version", "offset"], rows, len(rows) >= USN_ROWS)


def logfile(src: Source, opts: Options) -> Iterator[Block]:
    errors: list[str] = []
    rst, _ = ntfs_logfile.iter_logfile(src.read, min(src.size, 1 << 16), errors)
    if rst is None:
        yield blocks.properties("$LogFile", [("state", "empty (never mounted by Windows) or unreadable")]
                                + [("error", e) for e in errors])
        return
    ps = rst.log_page_size if rst.log_page_size in (4096, 8192, 16384, 65536) else 4096
    pages = max(1, -(-(src.size - 4 * ps) // LOG_WINDOW))
    page = min(opts.page, pages - 1)
    lo = 4 * ps + page * LOG_WINDOW
    rows: list[list[Any]] = []
    for pos in range(lo, min(src.size, lo + LOG_WINDOW) - ps + 1, ps):
        buf = src.read(pos, ps)
        if buf[:4] != b"RCRD":
            continue
        try:
            for r in ntfs_logfile.parse_page(buf, rst.data_offset):
                names = "; ".join(f"{s}:{fn.name}" for s, fn in r.names)
                rows.append([r.lsn, r.transaction, ntfs_logfile.op_name(r.redo), ntfs_logfile.op_name(r.undo),
                             r.target_attribute, r.target_vcn, names, pos])
        except ValueError as exc:
            errors.append(f"page at {pos}: {exc}")
    yield blocks.properties("$LogFile restart area", [
        ("version", rst.version), ("current LSN", rst.current_lsn), ("clean dismount", rst.clean),
        ("log page size", rst.log_page_size), ("log file size", rst.file_size), ("clients", ", ".join(rst.clients))])
    yield blocks.nav(page, pages, f"bytes {lo}-{min(src.size, lo + LOG_WINDOW) - 1}")
    yield blocks.table("Log records (whole records in each page)", ["LSN", "transaction", "redo", "undo",
                                                                   "target attribute", "target VCN", "file names",
                                                                   "page offset"], rows)
    if errors:
        yield blocks.text("Errors", "\n".join(errors[:200]))
