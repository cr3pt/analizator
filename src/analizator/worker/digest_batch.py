"""Private handoff of file entries from one isolated walker to isolated digest workers."""
import json
from collections.abc import Sequence

from analizator.contracts.types import FileEntry
from analizator.ipc.messages import EntryMsg, ProtocolError, decode, encode

BATCH_FILE = "digest-batch.json"
MAX_BATCH_BYTES = 2 << 20
MAX_BATCH_ENTRIES = 256
ENTRY_ONLY = frozenset({"entry"})


def pack(entries: Sequence[FileEntry], max_size: int) -> bytes:
    if not 1 <= len(entries) <= MAX_BATCH_ENTRIES:
        raise ValueError("invalid digest batch entry count")
    data = json.dumps([encode(EntryMsg(e)) for e in entries], ensure_ascii=True,
                      separators=(",", ":"), allow_nan=False).encode("ascii")
    # Use the same validation before sending and after reading.
    unpack(data, max_size)
    return data


def unpack(data: bytes, max_size: int) -> list[FileEntry]:
    if len(data) > MAX_BATCH_BYTES:
        raise ValueError("digest batch exceeds byte limit")
    try:
        values = json.loads(data)
    except (ValueError, RecursionError) as exc:
        raise ValueError("invalid digest batch JSON") from exc
    if type(values) is not list or not 1 <= len(values) <= MAX_BATCH_ENTRIES:
        raise ValueError("invalid digest batch entry count")
    entries: list[FileEntry] = []
    for value in values:
        if not isinstance(value, dict):
            raise ValueError("invalid digest batch entry")
        try:
            msg = decode(value, ENTRY_ONLY)
        except (ProtocolError, TypeError) as exc:
            raise ValueError("invalid digest batch entry") from exc
        if not isinstance(msg, EntryMsg):
            raise ValueError("invalid digest batch entry")
        e = msg.entry
        if e.kind != "file" or not e.allocated or not 0 < e.size <= max_size or not e.path.startswith("/") or "\0" in e.path:
            raise ValueError("digest batch requires allocated files within the scan limit")
        entries.append(e)
    return entries
