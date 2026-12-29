# FILE: src/analizator/plugins/standard/linux_journal.py
"""systemd journal detector (T-031b): /var/log/journal and /run/log/journal (*.journal, *.journal~).

Every entry becomes a `journal_entry`; sshd/sudo/su/useradd messages are classified with the
auth-log rules (unix_auth.classify) and stored as `auth_event` with ATT&CK ids instead.
"""
import re
from collections.abc import Iterable, Iterator
from dataclasses import replace
from typing import TYPE_CHECKING

from analizator.artifacts.linux_journal_format import Entry, Journal, JournalError
from analizator.contracts.types import Artifact, FileEntry
from analizator.plugins.standard.unix_auth import classify

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MODULE = "linux.journal"
PART_CHARS = 32 * 1024
JOURNAL = re.compile(r"^/(?:var|run)/log/journal/[^/]+/[^/]+\.journal~?$")
_KEEP = {"MESSAGE": "message", "SYSLOG_IDENTIFIER": "identifier", "_COMM": "comm", "_EXE": "exe",
         "_CMDLINE": "cmdline", "_PID": "pid", "_UID": "uid", "_SYSTEMD_UNIT": "unit", "_HOSTNAME": "host",
         "PRIORITY": "priority", "_TRANSPORT": "transport", "_SYSTEMD_USER_UNIT": "user_unit"}


def _text(v: bytes) -> str:
    return v.decode("utf-8", "backslashreplace")


def to_artifact(path: str, e: Entry) -> Artifact:
    data: dict[str, object] = {"severity": "info", "seqnum": e.seqnum, "boot_id": e.boot_id,
                               "monotonic_us": e.monotonic_us}
    for k, name in _KEEP.items():
        if k in e.fields:
            data[name] = _text(e.fields[k])
    ts = e.realtime_us * 1000 if 0 < e.realtime_us < 1 << 62 else None
    prog = (e.fields.get("SYSLOG_IDENTIFIER") or e.fields.get("_COMM") or b"").decode("utf-8", "backslashreplace")
    msg = e.fields.get("MESSAGE", b"").decode("utf-8", "backslashreplace")
    hit = classify(prog, msg)
    if hit is None:
        return Artifact(MODULE, "journal_entry", path, ts, data)
    kind, fields, attack, sev = hit
    return Artifact(MODULE, "auth_event", path, ts, {**data, "severity": sev, "event": kind, "program": prog,
                                                     **fields}, attack)


def _transport(artifact: Artifact) -> Iterator[Artifact]:
    """Keep JSON frames small even for escaped Unicode. Retain every text segment."""
    data = artifact.data
    lengths = {k: len(v) for k, v in data.items() if isinstance(v, str)}
    if sum(lengths.values()) <= PART_CHARS:
        yield artifact
        return
    # Keep short metadata and the start of each large field on the event.
    width = PART_CHARS // len(lengths)
    large = {k: v for k, v in data.items() if isinstance(v, str) and len(v) > width}
    first = {k: v[:width] for k, v in large.items()}
    yield replace(artifact, data={**data, **first, "continued_fields": {k: len(v) for k, v in large.items()}})
    for name, value in large.items():
        for offset in range(width, len(value), PART_CHARS):
            yield Artifact(MODULE, "journal_field_part", artifact.source_path, artifact.timestamp_ns, {
                "seqnum": data["seqnum"], "boot_id": data["boot_id"], "field": name,
                "offset_chars": offset, "total_chars": len(value), "text": value[offset:offset + PART_CHARS],
                "severity": "info", **({"discovery": data["discovery"]} if "discovery" in data else {})})


def _journal_entries(fs: FileSystem, entry: FileEntry, errors: list[str], *,
                     discovered: bool = False) -> Iterator[Artifact]:
    journal = None
    try:
        journal = Journal(lambda off, n: fs.read(entry.path, off, n), entry.size)
        if discovered and (journal.h.state not in (0, 1, 2) or journal.h.header_size % 8):
            raise JournalError("invalid systemd journal header layout")
        for record in journal.entries():
            artifact = to_artifact(entry.path, record)
            if discovered:
                artifact = replace(artifact, data={**artifact.data, "discovery": "deep_signature"})
            yield from _transport(artifact)
    except (OSError, JournalError) as exc:
        errors.append(f"{entry.path}: {exc}")
    if journal is None:
        return
    errors.extend(f"{entry.path}: {message}" for message in dict.fromkeys(journal.errors))
    if journal.suppressed_errors:
        errors.append(f"{entry.path}: {journal.suppressed_errors} further journal warnings")


def scan_journal(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    for entry in entries:
        if entry.kind != "file" or not entry.allocated or not JOURNAL.match(entry.path):
            continue
        yield from _journal_entries(fs, entry, errors)


def scan_relocated_journal(fs: FileSystem, entry: FileEntry, errors: list[str], *,
                           include_standard: bool = False) -> Iterator[Artifact]:
    """Reuse the normal journal decoding and auth classification independently of the filename."""
    if (entry.kind != "file" or not entry.allocated or entry.size < 208
            or (not include_standard and JOURNAL.match(entry.path))):
        return
    yield from _journal_entries(fs, entry, errors, discovered=True)
