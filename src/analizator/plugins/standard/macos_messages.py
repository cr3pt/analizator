# FILE: src/analizator/plugins/standard/macos_messages.py
"""iMessage / SMS history (T-028): ~/Library/Messages/chat.db.

message (text or, on macOS 13+, an NSArchiver "typedstream" attributedBody) joined with handle
(peer address), chat (via chat_message_join) and attachments (message_attachment_join).
Dates are Cocoa seconds (old) or nanoseconds (new), see timeutil.from_imessage.
"""
import re
import sqlite3
from collections.abc import Iterable, Iterator
from itertools import groupby, islice
from typing import Any

from analizator.artifacts.sqlite_mem import (
    MAX_DB,
    SQLITE_MAGIC,
    ArtifactDbError,
    columns,
    open_bytes,
    read_all,
    text,
)
from analizator.contracts.protocols import FileSystem
from analizator.contracts.types import Artifact, FileEntry
from analizator.timeutil import from_imessage

MODULE = "macos.messages"
ATTACHMENT_BATCH = 8  # per artifact, not a coverage limit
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


def _attachments(con: sqlite3.Connection) -> Iterator[tuple[int, dict[str, object]]]:
    if not {"message_id", "attachment_id"} <= columns(con, "message_attachment_join"):
        return
    cols = columns(con, "attachment")
    opt = [c for c in ("filename", "mime_type", "transfer_name", "total_bytes") if c in cols]
    if "ROWID" not in cols and not opt:
        return
    selected = ", ".join("a." + c for c in opt) or "NULL"
    q = (f"SELECT j.message_id, {selected} FROM message_attachment_join j "
         "JOIN attachment a ON a.ROWID = j.attachment_id "
         "WHERE typeof(j.message_id) = 'integer' ORDER BY j.message_id, j.attachment_id")
    for r in con.execute(q):
        yield r[0], {c: (text(v, 1024) if isinstance(v, str | bytes) else v)
                     for c, v in zip(opt, r[1:], strict=False)}


def rows(con: sqlite3.Connection, path: str, user: str | None) -> Iterator[Artifact]:
    mc = columns(con, "message")
    if not {"ROWID", "date"} <= mc:
        raise ArtifactDbError("message table missing or unknown schema")
    pick = [c for c in ("text", "attributedBody", "handle_id", "service", "is_from_me", "date_read",
                        "date_delivered", "guid") if c in mc]
    has_chat = {"chat_id", "message_id"} <= columns(con, "chat_message_join") and "chat_identifier" in columns(con, "chat")
    chat = ("(SELECT c.chat_identifier FROM chat_message_join j JOIN chat c ON c.ROWID = j.chat_id "
            "WHERE j.message_id = m.ROWID LIMIT 1)") if has_chat else "NULL"
    has_peer = "handle_id" in mc and {"ROWID", "id"} <= columns(con, "handle")
    peer = "(SELECT h.id FROM handle h WHERE h.ROWID = m.handle_id)" if has_peer else "NULL"
    selected = ", ".join(["m.ROWID", "m.date", *("m." + c for c in pick), peer, chat])
    attachment_groups = groupby(_attachments(con), key=lambda row: row[0])
    current = next(attachment_groups, None)
    # Merge ordered cursors by source rowid; the timeline orders artifacts by timestamp.
    for r in con.execute(f"SELECT {selected} FROM message m ORDER BY m.ROWID"):
        rowid, stamp = r[:2]
        while current is not None and current[0] < rowid:
            current = next(attachment_groups, None)
        matching = current is not None and current[0] == rowid
        attached = (item for _, item in current[1]) if matching else iter(())
        inline = list(islice(attached, ATTACHMENT_BATCH))
        tail = next(attached, None)
        d = dict(zip(pick, r[2:-2], strict=True))
        body = text(d.get("text"), 20_000) if d.get("text") else typedstream_text(d.get("attributedBody"))
        ts = _date(stamp)
        result = {
            "severity": "info", "user": user, "rowid": rowid, "text": body,
            "from_me": bool(d.get("is_from_me")), "peer": text(r[-2], 320),
            "service": text(d.get("service"), 50), "chat": text(r[-1], 320),
            "read_ns": _date(d.get("date_read")), "delivered_ns": _date(d.get("date_delivered")),
            "attachments": inline}
        if tail is not None:
            result["attachments_continued"] = True
        yield Artifact(MODULE, "message", path, ts, result)
        offset = len(inline)
        while tail is not None:
            batch = [tail, *islice(attached, ATTACHMENT_BATCH - 1)]
            yield Artifact(MODULE, "message_attachment_batch", path, ts, {
                "severity": "info", "user": user, "message_rowid": rowid, "offset": offset, "attachments": batch})
            offset += len(batch)
            tail = next(attached, None)
        if matching:
            current = next(attachment_groups, None)


def _snapshot(fs: FileSystem, entry: FileEntry, errors: list[str]) -> bytes:
    from analizator.preview.sqlite_wal import apply_wal

    data = read_all(fs, entry.path, entry.size)
    if not data.startswith(SQLITE_MAGIC) or data[18:20] != b"\x02\x02":
        return data
    path = entry.path + "-wal"
    try:
        wal = fs.stat(path)
        if wal.kind != "file" or not wal.allocated:
            raise ArtifactDbError("WAL is not an allocated regular file")
        if wal.size:
            raw = read_all(fs, path, wal.size, 64 << 20)
            page = int.from_bytes(data[16:18], "big")
            if int.from_bytes(raw[8:12], "big") != (65536 if page == 1 else page):
                raise ArtifactDbError("WAL page size mismatch")
            result = apply_wal(data, raw, MAX_DB)
            if result is None:
                raise ArtifactDbError("invalid or oversized WAL")
            data = result.data
            if result.ignored:
                errors.append(f"{path}: ignored {result.ignored} WAL frames")
    except (OSError, ValueError, LookupError, AttributeError) as exc:
        errors.append(f"{path}: only the main database could be analyzed ({exc})")
    # deserialize() cannot open WAL mode. Modify the private snapshot only.
    return data[:18] + b"\x01\x01" + data[20:]


def scan_messages(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    for e in entries:
        m = CHAT_DB.match(e.path)
        if m is None or e.kind != "file" or not e.allocated:
            continue
        try:
            con = open_bytes(_snapshot(fs, e, errors))
        except (OSError, ArtifactDbError) as exc:
            errors.append(f"{e.path}: {exc}")
            continue
        try:
            yield from rows(con, e.path, m["user"])
        except (sqlite3.Error, ArtifactDbError) as exc:
            errors.append(f"{e.path}: {exc}")
        finally:
            con.close()
