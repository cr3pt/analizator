"""Private handoff of file entries from one isolated walker to isolated digest workers."""
import json
from collections.abc import Callable, Iterator, Sequence

from analizator.contracts.types import FileEntry
from analizator.ipc.messages import MAX_FILE, MAX_READ, EntryMsg, ProtocolError, decode, encode
from analizator.worker.client import Channel

BATCH_FILE = "digest-batch.json"
MAX_BATCH_BYTES = MAX_READ
CONTROL_FILE = MAX_FILE - 1
MAX_BATCH_ENTRIES = 256
ENTRY_ONLY = frozenset({"entry"})


def pack(entries: Sequence[FileEntry], max_size: int | None, *, catalog: bool = False) -> bytes:
    if not 1 <= len(entries) <= MAX_BATCH_ENTRIES:
        raise ValueError("invalid digest batch entry count")
    data = json.dumps([encode(EntryMsg(e)) for e in entries], ensure_ascii=True,
                      separators=(",", ":"), allow_nan=False).encode("ascii")
    # Use the same validation before sending and after reading.
    unpack(data, max_size, catalog=catalog)
    return data


def unpack(data: bytes, max_size: int | None, *, catalog: bool = False) -> list[FileEntry]:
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
            msg = decode(value, ENTRY_ONLY, results=True)
        except (ProtocolError, TypeError) as exc:
            raise ValueError("invalid digest batch entry") from exc
        if not isinstance(msg, EntryMsg):
            raise ValueError("invalid digest batch entry")
        e = msg.entry
        if (not catalog and e.kind != "file") or not e.path.startswith("/") or "\0" in e.path:
            raise ValueError("invalid file in scan batch")
        if max_size is not None and (not e.allocated or not 0 < e.size <= max_size):
            raise ValueError("digest batch requires allocated files within the scan limit")
        entries.append(e)
    return entries



def feed(ch: Channel, max_size: int | None, done: Callable[[], None] | None = None, *, catalog: bool = False) -> Iterator[FileEntry]:
    """The supervisor supplies bounded batches on a virtual file, never a host path."""
    while data := ch.read(0, MAX_BATCH_BYTES, CONTROL_FILE):
        yield from unpack(data, max_size, catalog=catalog)
        if done is not None:
            done()
