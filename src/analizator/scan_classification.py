"""One streamed read produces the digest and a bounded prefix, never stored as raw evidence."""
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from analizator.contracts.types import Artifact, FileEntry
from analizator.detect.disguised_name import shortcut_target
from analizator.detect.hashlist import file_chunks
from analizator.hashing import Digests, hash_chunks
from analizator.ipc.messages import MAX_STR, EntryMsg, decode, encode
from analizator.native_core import kernel
from analizator.plugins.standard import signatures
from analizator.scan_activity import span

_file_hashes = kernel("file_hashes")
if _file_hashes is not None:
    try:
        hash_chunks(())  # Honor disabled algorithms on restricted Python builds.
    except ValueError:
        _file_hashes = None

# For larger buffers the platform hashlib backend is faster on the benchmark.
_SMALL_FILE = 1024

MODULE = "detect.hashlist"
KIND = "file_classification"


@dataclass(frozen=True)
class Packet:
    entry: FileEntry
    digest: Digests | None
    prefix: bytes | None
    sibling_dir: bool
    hash_reason: str | None
    read_error: str | None = None


def read(fs: Any, e: FileEntry, limit: int | None, errors: list[str], activity: Any = None) -> Artifact:
    prefix = bytearray()
    digest = None
    reason = None
    read_error = None
    length = min(e.size, signatures.HEADER_LEN)

    native = _file_hashes if e.size <= _SMALL_FILE else None

    def capture() -> Iterator[bytes]:
        for block in file_chunks(fs, e):
            if len(prefix) < length:
                prefix.extend(block[:length - len(prefix)])
            yield bytes(block) if native is not None and type(block) is not bytes else block

    if not e.allocated:
        reason = "unallocated"
    elif limit is not None and not e.size:
        reason = "empty"
    elif limit is not None and e.size > limit:
        reason = "file_limit"
        reader = getattr(fs, "read_header", None)
        try:
            head = reader(e, length) if reader else fs.read(e.path, 0, length)
            if len(head) != length:
                raise OSError("incomplete header")
            prefix.extend(head)
        except OSError as exc:
            errors.append(f"{e.path}: classification header: {exc}")
    else:
        try:
            with span(activity, "hashes", e.path):
                if native is not None:
                    digest = Digests(*native(capture()))
                else:
                    digest = hash_chunks(capture())
        except OSError as exc:
            reason = "read"
            read_error = str(exc)
            errors.append(f"{e.path}: classification hash: {read_error}")

    sibling_dir = False
    if e.allocated and (sibling := shortcut_target(e.path)) and (stat := getattr(fs, "stat", None)):
        try:
            found = stat(sibling)
        except OSError:
            found = None
        sibling_dir = bool(found is not None and found.kind == "dir" and found.allocated)
    data = {"entry": encode(EntryMsg(e)), "prefix": prefix.hex() if e.allocated and len(prefix) == length else None,
            "sibling_dir": sibling_dir, "hash_reason": reason, "digest": None}
    if read_error is not None:
        # The worker may stop after the cursor but before its final error list.
        data["read_error"] = read_error[:MAX_STR]
    if digest is not None:
        data["digest"] = {"size": digest.size, "md5": digest.md5, "sha1": digest.sha1, "sha256": digest.sha256}
    return Artifact(MODULE, KIND, e.path, e.mtime_ns, data)


def unpack(art: Artifact, limit: int | None) -> Packet:
    from analizator.known import digests_from

    data = art.data
    if (art.module != MODULE or art.kind != KIND
            or set(data) - {"read_error"} != {"entry", "prefix", "sibling_dir", "hash_reason", "digest"}
            or type(data["entry"]) is not dict or type(data["sibling_dir"]) is not bool):
        raise ValueError("invalid file classification record")
    msg = decode(data["entry"], frozenset({"entry"}), results=True)
    if (not isinstance(msg, EntryMsg) or msg.entry.kind != "file" or msg.entry.path == "/"
            or msg.entry.path != art.source_path or msg.entry.mtime_ns != art.timestamp_ns):
        raise ValueError("invalid file classification identity")
    e = msg.entry
    reason = data["hash_reason"]
    prefix = data["prefix"]
    n = min(e.size, signatures.HEADER_LEN)
    if prefix is not None:
        if (type(prefix) is not str or len(prefix) != n * 2 or prefix.strip("0123456789abcdef")
                or not e.allocated):
            raise ValueError("invalid file classification header")
        prefix = bytes.fromhex(prefix)
    d = None
    expected = None
    if not e.allocated:
        expected = "unallocated"
    elif limit is not None:
        expected = "empty" if not e.size else "file_limit" if e.size > limit else None
    if data["digest"] is not None:
        if (expected is not None or reason is not None or type(data["digest"]) is not dict
                or set(data["digest"]) != {"size", "md5", "sha1", "sha256"} or prefix is None):
            raise ValueError("unexpected file classification digest")
        d = digests_from(Artifact(MODULE, "file_digest", e.path, e.mtime_ns, data["digest"]))
        if d is None or d.size != e.size:
            raise ValueError("invalid file classification digest")
    elif reason != (expected or "read"):
        raise ValueError("invalid file classification reason")
    if data["sibling_dir"] and (not e.allocated or shortcut_target(e.path) is None):
        raise ValueError("invalid file classification sibling")
    detail = None
    if "read_error" in data:
        raw = data["read_error"]
        if reason != "read" or type(raw) is not str or len(raw) > MAX_STR:
            raise ValueError("invalid classification read error")
        detail = raw
    return Packet(e, d, prefix, data["sibling_dir"], reason, detail)


class _SavedHeader:
    def __init__(self, packet: Packet) -> None:
        self.packet = packet

    def read_header(self, entry: FileEntry, n: int) -> bytes:
        p = self.packet
        if entry != p.entry or p.prefix is None or len(p.prefix) != n:
            raise OSError("header unavailable")
        return p.prefix

    def stat(self, path: str) -> FileEntry | None:
        if self.packet.sibling_dir and path == shortcut_target(self.packet.entry.path):
            return FileEntry(path, 0, "dir", 0)
        return None


def annotate(packet: Packet, trace: Any) -> Iterator[Artifact]:
    """Run only the existing pure header classifier; no file/host reads on this side."""
    yield from signatures.scan_signatures(_SavedHeader(packet), (packet.entry,), trace=trace)
