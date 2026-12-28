# FILE: src/analizator/preview/ntfs.py
"""Preview of NTFS metadata files and Recycle Bin $I files (T-052f). Runs in the worker only.

The file is chosen by its NTFS name and confirmed by its content, so a user file that only
borrows the name falls back to Hex. Large files ($MFT, $UsnJrnl:$J, $LogFile) are shown in pages.
"""
import re
from collections.abc import Iterator
from typing import Any

from analizator.artifacts import ntfs_meta, ntfs_secure
from analizator.artifacts.ntfs_record import NtfsError
from analizator.plugins.standard import ntfs_usn
from analizator.plugins.standard.windows_recyclebin import parse_i
from analizator.preview import blocks
from analizator.preview.blocks import Block
from analizator.preview.ntfs_pages import logfile, mft, usn
from analizator.preview.plugin import Options, PreviewError, Source
from analizator.timeutil import to_iso

NAME = "ntfs"
SDS_ROWS = 2000
_I = re.compile(r"^\$I[^:]+$", re.IGNORECASE)


def kind(head: bytes, name: str) -> str | None:
    checks = {
        "$MFT": head[:4] == b"FILE", "$MFTMirr": head[:4] == b"FILE", "$Boot": head[3:11] == b"NTFS    ",
        "$AttrDef": head[:4] == b"$\0S\0", "$LogFile": head[:4] in (b"RSTR", b"CHKD") or not head.strip(b"\xff"),
        "$Secure:$SDS": len(head) >= 20, "$UpCase:$Info": len(head) == 32, "$Bitmap": True,
        "$UsnJrnl:$J": True, "$UsnJrnl:$Max": len(head) >= 32,
    }
    if name in checks:
        return name if checks[name] else None
    if _I.match(name) and head[:8] in (b"\x01" + bytes(7), b"\x02" + bytes(7)):
        return "$I"
    return None


def probe(head: bytes, name: str) -> int:
    return 95 if kind(head, name) else 0


def _iso(ns: int | None) -> str | None:
    return to_iso(ns) if ns is not None else None


def _boot(src: Source) -> Iterator[Block]:
    b = ntfs_meta.parse_boot(src.read(0, 512))
    yield blocks.properties("NTFS boot sector ($Boot)", b.items())
    if not b.signature_ok:
        yield blocks.findings("Findings", [blocks.finding("low", "boot_signature", "0x55AA signature missing")])


def _attrdef(src: Source) -> Iterator[Block]:
    rows = ntfs_meta.parse_attrdef(src.read(0, min(src.size, 64 * 1024)))
    cols = ["name", "type", "known", "flags", "min_size", "max_size", "display_rule", "collation"]
    yield blocks.table("Attribute definitions ($AttrDef)", cols, [[r[c] for c in cols] for r in rows])
    odd = [r["name"] for r in rows if not r["known"] and r["name"] != "$LOGGED_UTILITY_STREAM"]
    if odd:
        yield blocks.findings("Findings", [blocks.finding("info", "attrdef", f"non-standard entries: {odd[:20]}")])


def _sds(src: Source, opts: Options) -> Iterator[Block]:
    errors: list[str] = []
    rows: list[list[Any]] = []
    owners: dict[str, int] = {}
    for d in ntfs_secure.iter_sds(src.read, src.size, errors):
        if d.owner:
            owners[d.owner] = owners.get(d.owner, 0) + 1
        if len(rows) < SDS_ROWS:
            aces = "; ".join(f"{t} {sid} ({ntfs_secure.sid_name(sid)}) {m:#x}" for t, _, sid, m in d.dacl[:12])
            rows.append([d.security_id, d.owner, ntfs_secure.sid_name(d.owner or ""), d.group, aces])
    yield blocks.table("Owners", ["SID", "name", "descriptors"],
                       [[s, ntfs_secure.sid_name(s), n] for s, n in sorted(owners.items(), key=lambda x: -x[1])])
    yield blocks.table("Security descriptors ($Secure:$SDS)", ["security id", "owner", "owner name", "group", "DACL"],
                       rows, len(rows) >= SDS_ROWS)
    if errors:
        yield blocks.text("Errors", "\n".join(errors[:200]))


def _upcase(src: Source) -> Iterator[Block]:
    yield blocks.properties("$UpCase:$Info", list(ntfs_meta.parse_upcase_info(src.read(0, 32)).items()))


def _bitmap(src: Source) -> Iterator[Block]:
    stats = ntfs_meta.bitmap_stats(src.read, src.size)
    yield blocks.properties("Cluster allocation ($Bitmap)", list(stats.items()) + [
        ("note", "the last bits may be padding past the volume end; the scan reports exact counts from $Boot")])


def _usn_max(src: Source) -> Iterator[Block]:
    info = ntfs_usn.parse_max(src.read(0, 32))
    yield blocks.properties("USN journal ($UsnJrnl:$Max)", [
        *info.items(), ("journal created (UTC)", _iso(info["created_ns"]))])


def _recycle(src: Source) -> Iterator[Block]:
    info = parse_i(src.read(0, min(src.size, 64 * 1024)))
    yield blocks.properties("Recycle Bin item ($I)", [
        ("original path", info["original_path"]), ("size", info["size"]), ("deleted", _iso(info["deleted_ns"])),
        ("format version", info["version"]), ("content file", "$R" + src.name[2:])])


def render(src: Source, opts: Options) -> Iterator[Block]:
    k = kind(src.read(0, 64), src.name)
    handlers: dict[str, Any] = {
        "$MFT": lambda: mft(src, opts), "$MFTMirr": lambda: mft(src, opts), "$Boot": lambda: _boot(src),
        "$AttrDef": lambda: _attrdef(src), "$LogFile": lambda: logfile(src, opts), "$Secure:$SDS": lambda: _sds(src, opts),
        "$UpCase:$Info": lambda: _upcase(src), "$Bitmap": lambda: _bitmap(src), "$UsnJrnl:$J": lambda: usn(src, opts),
        "$I": lambda: _recycle(src), "$UsnJrnl:$Max": lambda: _usn_max(src),
    }
    if k is None:
        raise PreviewError("not an NTFS metadata file")
    try:
        yield from handlers[k]()
    except NtfsError as exc:
        raise PreviewError(f"{k}: {exc}") from exc

