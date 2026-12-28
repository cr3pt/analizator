# FILE: src/analizator/plugins/standard/linux_journal.py
"""systemd journal detector (T-031b): /var/log/journal and /run/log/journal (*.journal, *.journal~).

Every entry becomes a `journal_entry`; sshd/sudo/su/useradd messages are classified with the
auth-log rules (unix_auth.classify) and stored as `auth_event` with ATT&CK ids instead.
"""
import re
from collections.abc import Iterable, Iterator
from typing import TYPE_CHECKING

from analizator.artifacts.linux_journal_format import Entry, Journal, JournalError
from analizator.contracts.types import Artifact, FileEntry
from analizator.plugins.standard.unix_auth import classify

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MODULE = "linux.journal"
MAX_FILE = 512 << 20
MAX_EVENTS = 500_000
MAX_VALUE = 2000
JOURNAL = re.compile(r"^/(?:var|run)/log/journal/[^/]+/[^/]+\.journal~?$")
_KEEP = {"MESSAGE": "message", "SYSLOG_IDENTIFIER": "identifier", "_COMM": "comm", "_EXE": "exe",
         "_CMDLINE": "cmdline", "_PID": "pid", "_UID": "uid", "_SYSTEMD_UNIT": "unit", "_HOSTNAME": "host",
         "PRIORITY": "priority", "_TRANSPORT": "transport", "_SYSTEMD_USER_UNIT": "user_unit"}


def _text(v: bytes) -> str:
    return v[:MAX_VALUE].decode("utf-8", "backslashreplace")


def to_artifact(path: str, e: Entry) -> Artifact:
    data: dict[str, object] = {"severity": "info", "seqnum": e.seqnum, "boot_id": e.boot_id,
                               "monotonic_us": e.monotonic_us}
    for k, name in _KEEP.items():
        if k in e.fields:
            data[name] = _text(e.fields[k])
    ts = e.realtime_us * 1000 if 0 < e.realtime_us < 1 << 62 else None
    prog, msg = str(data.get("identifier") or data.get("comm") or ""), str(data.get("message") or "")
    hit = classify(prog, msg)
    if hit is None:
        return Artifact(MODULE, "journal_entry", path, ts, data)
    kind, fields, attack, sev = hit
    return Artifact(MODULE, "auth_event", path, ts, {**data, "severity": sev, "event": kind, "program": prog,
                                                     **fields}, attack)


def scan_journal(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    left = MAX_EVENTS
    for f in entries:
        if f.kind != "file" or not f.allocated or not JOURNAL.match(f.path):
            continue
        try:
            if f.size > MAX_FILE:
                raise OSError(f"{f.size} bytes exceeds {MAX_FILE}")
            j = Journal(fs.read(f.path, 0, f.size))
            for e in j.entries():
                yield to_artifact(f.path, e)
                left -= 1
                if left <= 0:
                    errors.append(f"journal: limit of {MAX_EVENTS} entries reached")
                    return
        except (OSError, JournalError) as exc:
            errors.append(f"{f.path}: {exc}")
            continue
        errors.extend(f"{f.path}: {m}" for m in dict.fromkeys(j.errors[:20]))
