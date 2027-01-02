# FILE: src/analizator/plugins/standard/mail_stores.py
"""Mail stores on the volume (T-055b), detector `mail`: what the GUI Mail tab lists and browses.

Candidates are picked by name (cheap), then confirmed by their first bytes: Outlook PST/OST/PAB
(!BDN + client magic), Outlook for Mac archives (.olm, a ZIP), mbox (Thunderbird folders next to their .msf index, *.mbox, /var/mail),
and folders of single messages (.eml, Apple Mail .emlx, Outlook .msg) as one store per folder.
Messages are not parsed here; the preview plugins do that on demand in the worker.
"""
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import TYPE_CHECKING

from analizator.contracts.types import Artifact, FileEntry
from analizator.native_core import kernel

_mail_store = kernel("mail_store")


if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MODULE = "mail.store"
KIND = "mail_store"
HEAD = 4096
OUTLOOK = {b"SM": "pst", b"SO": "ost", b"AB": "pab"}
SPOOL = ("/var/mail/", "/var/spool/mail/", "/private/var/mail/")
HEADER = re.compile(rb"^(Received|From|Return-Path|Delivered-To|MIME-Version|Message-ID|Date|Subject|To|"
                    rb"X-[\w-]+|DKIM-Signature|Authentication-Results|ARC-[\w-]+):", re.IGNORECASE | re.MULTILINE)
SINGLE = {".eml": "eml", ".emlx": "emlx", ".msg": "msg"}


@dataclass(slots=True)
class Folder:
    fmt: str
    files: int = 0
    size: int = 0
    deleted: int = 0
    mtime_ns: int | None = None


def client(path: str) -> str:
    low = path.lower()
    if low.endswith(".olm"):
        return "Outlook for Mac"
    for key, name in (("thunderbird", "Thunderbird"), ("/library/mail/", "Apple Mail"),
                      ("windows live mail", "Windows Live Mail"), ("/outlook", "Outlook"),
                      ("/microsoft/outlook", "Outlook"), ("/var/mail/", "Unix mail spool"),
                      ("/var/spool/mail/", "Unix mail spool"), ("evolution", "Evolution"),
                      ("/mail/", "mail folder")):
        if key in low:
            return name
    return ""


def sniff(head: bytes, name: str) -> str | None:
    """Store format from the first bytes, or None (name alone never decides)."""
    low = name.lower()
    if _mail_store and type(head) is bytes and low.isascii():
        return _mail_store(head, low)
    if head.startswith(b"!BDN"):
        return OUTLOOK.get(head[8:10], "pst")
    if head.startswith(b"From ") and b"\n" in head[:1000]:
        return "mbox"
    if low.endswith(".olm") and head.startswith(b"PK\x03\x04"):
        return "olm"
    if low.endswith(".msg") and head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "msg"
    if low.endswith(".emlx") and re.match(rb"\d{1,12}\s*\n", head):
        return "emlx"
    if low.endswith(".eml") and HEADER.search(head[:HEAD]):
        return "eml"
    return None


def _candidate(e: FileEntry, msf: set[str]) -> bool:
    low = e.path.lower()
    name = low.rsplit("/", 1)[-1]
    return (low.endswith((".pst", ".ost", ".pab", ".nst", ".olm", ".mbox", ".mbx", ".eml", ".emlx", ".msg"))
            or name == "mbox" or e.path in msf or low.startswith(SPOOL))


def _newest(a: int | None, b: int | None) -> int | None:
    return b if a is None else a if b is None else max(a, b)


def scan_mail(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    files = [e for e in entries if e.kind == "file" and e.size > 0]
    msf = {e.path[:-4] for e in files if e.path.lower().endswith(".msf")}
    folders: dict[tuple[str, str], Folder] = {}
    for e in files:
        if not _candidate(e, msf) or e.path.lower().endswith(".msf"):
            continue
        try:
            head = bytes(fs.read(e.path, 0, min(HEAD, e.size)))
        except (OSError, ValueError, RuntimeError) as exc:
            errors.append(f"mail: {e.path}: {exc}")
            continue
        fmt = sniff(head, e.path)
        if fmt is None:
            continue
        if fmt in SINGLE.values():
            parent = e.path.rsplit("/", 1)[0] or "/"
            f = folders.setdefault((parent, fmt), Folder(fmt))
            f.files += 1
            f.size += e.size
            f.deleted += not e.allocated
            f.mtime_ns = _newest(f.mtime_ns, e.mtime_ns)
            continue
        yield Artifact(MODULE, KIND, e.path, e.mtime_ns, {
            "format": fmt, "container": "file", "size": e.size, "client": client(e.path),
            "deleted": not e.allocated, "severity": "info"})
    for (path, _), f in sorted(folders.items()):
        yield Artifact(MODULE, KIND, path, f.mtime_ns, {
            "format": f.fmt, "container": "folder", "files": f.files, "size": f.size, "client": client(path + "/"),
            "deleted": f.deleted, "severity": "info"})
