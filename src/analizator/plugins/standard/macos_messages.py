# FILE: src/analizator/plugins/standard/macos_messages.py
"""iMessage / SMS history (T-028): ~/Library/Messages/chat.db.

message (text or, on macOS 13+, an NSArchiver "typedstream" attributedBody) joined with handle
(peer address), chat (via chat_message_join) and attachments (message_attachment_join).
Dates are Cocoa seconds (old) or nanoseconds (new), see timeutil.from_imessage.
"""
import re
import sqlite3
from collections.abc import Iterable, Iterator
from typing import Any

from analizator.artifacts.sqlite_mem import ArtifactDbError, columns, open_bytes, read_all, text
from analizator.contracts.protocols import FileSystem
from analizator.contracts.types import Artifact, FileEntry
from analizator.timeutil import from_imessage

MODULE = "macos.messages"
MAX_ROWS = 1_000_000
CHAT_DB = re.compile(r"^/(?:private/var/mobile|Users/(?P<user>[^/]+))/Library/(?:SMS|Messages)/(?:sms|chat)\.db$")


def typedstream_text(blob: Any) -> str | None:
    """Text of an NSAttributedString archived with NSArchiver (attributedBody)."""
    if not isinstance(blob, bytes):
        return None
    i = blob.find(b"NSString")
    if i < 0:
        return None
    j = blob.find(b"\x2b", i + 8, i + 20)  # '+' introduces the C string
    if j < 0 or j + 1 >= len(blob):
        return None
    n, p = blob[j + 1], j + 2
    if n == 0x81:
        n, p = int.from_bytes(blob[p:p + 2], "little"), p + 2
    elif n == 0x82:
        n, p = int.from_bytes(blob[p:p + 4], "little"), p + 4
    return blob[p:p + n].decode("utf-8", "backslashreplace")[:20_000] if n else ""


def _date(v: Any) -> int | None:
    if not isinstance(v, int | float) or v <= 0:
        return None
    try:
        return from_imessage(v)
    except (OverflowError, ValueError):
        return None


def _attachments(con: sqlite3.Connection) -> dict[int, list[dict[str, object]]]:
    if not {"message_id", "attachment_id"} <= columns(con, "message_attachment_join"):
        return {}
    cols = columns(con, "attachment")
    opt = [c for c in ("filename", "mime_type", "transfer_name", "total_bytes") if c in cols]
    if "ROWID" not in cols and not opt:
        return {}
    out: dict[int, list[dict[str, object]]] = {}
    q = (f"SELECT j.message_id, {', '.join('a.' + c for c in opt) or 'NULL'} FROM message_attachment_join j "
         f"JOIN attachment a ON a.ROWID = j.attachment_id LIMIT {MAX_ROWS}")
    for r in con.execute(q):
        out.setdefault(r[0], []).append({c: (text(v, 1024) if isinstance(v, str | bytes) else v)
                                         for c, v in zip(opt, r[1:], strict=False)})
    return out


def rows(con: sqlite3.Connection, path: str, user: str | None) -> Iterator[Artifact]:
    mc = columns(con, "message")
    if not {"ROWID", "date"} <= mc:
        raise ArtifactDbError("message table missing or unknown schema")
    pick = [c for c in ("text", "attributedBody", "handle_id", "service", "is_from_me", "date_read",
                        "date_delivered", "guid") if c in mc]
    has_chat = {"chat_id", "message_id"} <= columns(con, "chat_message_join") and "chat_identifier" in columns(con, "chat")
    chat_sel = ", (SELECT c.chat_identifier FROM chat_message_join j JOIN chat c ON c.ROWID = j.chat_id " \
               "WHERE j.message_id = m.ROWID LIMIT 1)" if has_chat else ", NULL"
    handles = {r[0]: text(r[1], 320) for r in con.execute("SELECT ROWID, id FROM handle")} \
        if {"ROWID", "id"} <= columns(con, "handle") else {}
    atts = _attachments(con)
    q = f"SELECT m.ROWID, m.date, {', '.join('m.' + c for c in pick)}{chat_sel} FROM message m " \
        f"ORDER BY m.date LIMIT {MAX_ROWS}"
    for r in con.execute(q):
        d = dict(zip(pick, r[2:-1], strict=False))
        body = text(d.get("text"), 20_000) if d.get("text") else typedstream_text(d.get("attributedBody"))
        yield Artifact(MODULE, "message", path, _date(r[1]), {
            "severity": "info", "user": user, "rowid": r[0], "text": body,
            "from_me": bool(d.get("is_from_me")), "peer": handles.get(d.get("handle_id")),
            "service": text(d.get("service"), 50), "chat": text(r[-1], 320),
            "read_ns": _date(d.get("date_read")), "delivered_ns": _date(d.get("date_delivered")),
            "attachments": atts.get(r[0], [])})


def scan_messages(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    for e in entries:
        m = CHAT_DB.match(e.path)
        if m is None or e.kind != "file" or not e.allocated:
            continue
        try:
            con = open_bytes(read_all(fs, e.path, e.size))
        except (OSError, ArtifactDbError) as exc:
            errors.append(f"{e.path}: {exc}")
            continue
        try:
            yield from rows(con, e.path, m["user"])
        except (sqlite3.Error, ArtifactDbError) as exc:
            errors.append(f"{e.path}: {exc}")
        finally:
            con.close()
