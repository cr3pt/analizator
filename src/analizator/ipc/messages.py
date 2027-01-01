"""Typed, strictly validated IPC messages (protocol v1). See docs/INTERFACES.md "IPC".

decode() takes the set of message types the SENDER may legally send, so a compromised worker
cannot forge parent-only messages (e.g. read_result).
"""
import base64
import binascii
import json
import re
from dataclasses import dataclass
from typing import Any

from analizator.contracts.types import Artifact, FileEntry

PROTOCOL_VERSION = 1
MAX_READ = 1 << 20
MAX_STR = 4096
MAX_ID = (1 << 53) - 1
MAX_ARTIFACT_JSON = 1 << 20
MAX_ATTACK_ITEMS = 64
_SHA256 = re.compile(r"[0-9a-f]{64}", re.ASCII)


class ProtocolError(ValueError):
    """Well-formed JSON that violates the protocol. The connection must be closed."""


@dataclass(frozen=True, slots=True)
class Hello:
    module: str
    version: str


@dataclass(frozen=True, slots=True)
class ReadRequest:
    id: int
    offset: int
    length: int
    file: int = 0  # index into the evidence file set (T-037b); 0 = the only/first file


@dataclass(frozen=True, slots=True)
class Stat:
    """Worker asks for the size of evidence file `file` (T-037b)."""
    id: int
    file: int


@dataclass(frozen=True, slots=True)
class StatResult:
    id: int
    size: int | None  # None: the file does not exist


@dataclass(frozen=True, slots=True)
class ReadResult:
    id: int
    data: bytes


@dataclass(frozen=True, slots=True)
class CachedSha256:
    id: int
    identity: str  # bounded opaque identifier for a file already seen in the fused scan


@dataclass(frozen=True, slots=True)
class CachedSha256Result:
    id: int
    sha256: str | None


@dataclass(frozen=True, slots=True)
class ErrorMsg:
    id: int | None
    message: str


@dataclass(frozen=True, slots=True)
class ArtifactMsg:
    artifact: Artifact


@dataclass(frozen=True, slots=True)
class EntryMsg:
    entry: FileEntry


@dataclass(frozen=True, slots=True)
class Done:
    count: int = 0


Message = (Hello | ReadRequest | Stat | StatResult | ReadResult | CachedSha256 | CachedSha256Result
           | ErrorMsg | ArtifactMsg | EntryMsg | Done)
WORKER_TO_PARENT = frozenset({"hello", "read", "stat", "cached_sha256", "error", "artifact", "entry", "done"})
ENTRY_KINDS = frozenset({"file", "dir", "symlink", "other"})
TIME_FIELDS = ("mtime_ns", "atime_ns", "ctime_ns", "btime_ns")
PARENT_TO_WORKER = frozenset({"read_result", "stat_result", "cached_sha256_result", "error"})
MAX_FILE = (1 << 48) - 1


def _int(v: Any, name: str, lo: int = 0, hi: int = MAX_ID) -> int:
    if type(v) is not int or not lo <= v <= hi:
        raise ProtocolError(f"{name} must be an integer in {lo}..{hi}")
    return v


def _str(v: Any, name: str) -> str:
    if type(v) is not str or len(v) > MAX_STR:
        raise ProtocolError(f"{name} must be a string of at most {MAX_STR} characters")
    return v


def _result_text(value: Any, name: str, results: bool) -> str:
    if results and type(value) is str:
        return value
    return _str(value, name)


def _keys(obj: dict[str, Any], required: set[str], optional: frozenset[str] = frozenset()) -> None:
    keys = set(obj) - {"v", "type"}
    if not required <= keys or keys - required - optional:
        raise ProtocolError(f"unexpected fields for {obj.get('type')!r}: {sorted(keys)}")


def encode(msg: Message) -> dict[str, Any]:
    match msg:
        case Hello(module, version):
            body: dict[str, Any] = {"type": "hello", "module": module, "version": version}
        case ReadRequest(id, offset, length, file):
            body = {"type": "read", "id": id, "offset": offset, "length": length}
            if file:
                body["file"] = file
        case Stat(id, file):
            body = {"type": "stat", "id": id, "file": file}
        case StatResult(id, size):
            body = {"type": "stat_result", "id": id, "size": size}
        case ReadResult(id, data):
            body = {"type": "read_result", "id": id, "data": base64.b64encode(data).decode("ascii")}
        case CachedSha256(id, identity):
            body = {"type": "cached_sha256", "id": id, "identity": identity}
        case CachedSha256Result(id, sha256):
            body = {"type": "cached_sha256_result", "id": id, "sha256": sha256}
        case ErrorMsg(id, message):
            body = {"type": "error", "id": id, "message": message}
        case ArtifactMsg(a):
            body = {"type": "artifact", "module": a.module, "kind": a.kind, "source_path": a.source_path,
                    "timestamp_ns": a.timestamp_ns, "data": a.data, "attack": list(a.attack)}
        case EntryMsg(e):
            body = {"type": "entry", "path": e.path, "inode": e.inode, "kind": e.kind, "size": e.size,
                    "allocated": e.allocated, **{f: getattr(e, f) for f in TIME_FIELDS}}
        case Done(count):
            body = {"type": "done", "count": count}
        case _:
            raise ProtocolError(f"cannot encode {type(msg).__name__}")
    return {"v": PROTOCOL_VERSION, **body}


def decode(obj: dict[str, Any], allowed: frozenset[str], *, results: bool = False) -> Message:
    if obj.get("v") != PROTOCOL_VERSION or type(obj.get("v")) is not int:
        raise ProtocolError(f"unsupported protocol version {obj.get('v')!r}")
    kind = obj.get("type")
    if type(kind) is not str or kind not in allowed:
        raise ProtocolError(f"message type {kind!r} not allowed here")
    if kind == "hello":
        _keys(obj, {"module", "version"})
        return Hello(_str(obj["module"], "module"), _str(obj["version"], "version"))
    if kind == "read":
        _keys(obj, {"id", "offset", "length"}, frozenset({"file"}))
        return ReadRequest(_int(obj["id"], "id"), _int(obj["offset"], "offset"),
                           _int(obj["length"], "length", 0, MAX_READ),
                           _int(obj.get("file", 0), "file", 0, MAX_FILE))
    if kind == "stat":
        _keys(obj, {"id", "file"})
        return Stat(_int(obj["id"], "id"), _int(obj["file"], "file", 0, MAX_FILE))
    if kind == "stat_result":
        _keys(obj, {"id", "size"})
        size = obj["size"]
        return StatResult(_int(obj["id"], "id"), None if size is None else _int(size, "size", 0, (1 << 63) - 1))
    if kind == "read_result":
        _keys(obj, {"id", "data"})
        return ReadResult(_int(obj["id"], "id"), _decode_data(obj["data"]))
    if kind == "cached_sha256":
        _keys(obj, {"id", "identity"})
        return CachedSha256(_int(obj["id"], "id"), _sha256(obj["identity"]))
    if kind == "cached_sha256_result":
        _keys(obj, {"id", "sha256"})
        return CachedSha256Result(_int(obj["id"], "id"), None if obj["sha256"] is None else _sha256(obj["sha256"]))
    if kind == "error":
        _keys(obj, {"id", "message"})
        ident = obj["id"]
        return ErrorMsg(None if ident is None else _int(ident, "id"), _result_text(obj["message"], "message", results))
    if kind == "done":
        _keys(obj, {"count"})
        return Done(_int(obj["count"], "count"))
    if kind == "entry":
        return _decode_entry(obj, results)
    return _decode_artifact(obj, results)


def _sha256(v: Any) -> str:
    if type(v) is not str or _SHA256.fullmatch(v) is None:
        raise ProtocolError("invalid digest")
    return v


def _decode_data(v: Any) -> bytes:
    if type(v) is not str:
        raise ProtocolError("data must be a base64 string within the read limit")
    return decode_read_data(v)


def decode_read_data(v: str | memoryview) -> bytes:
    """Validate the same limits and alphabet for JSON strings and wire slices."""
    if len(v) > (MAX_READ // 3 + 1) * 4:
        raise ProtocolError("data must be a base64 string within the read limit")
    try:
        data = v.encode("ascii") if isinstance(v, str) else v
        raw = binascii.a2b_base64(data, strict_mode=True, ignorechars=b"")
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise ProtocolError("data is not valid base64") from exc
    if len(raw) > MAX_READ:
        raise ProtocolError("data exceeds the read limit")
    return raw


def _decode_artifact(obj: dict[str, Any], results: bool) -> ArtifactMsg:
    _keys(obj, {"module", "kind", "source_path", "timestamp_ns", "data", "attack"})
    ts = obj["timestamp_ns"]
    data, attack = obj["data"], obj["attack"]
    if type(data) is not dict or type(attack) is not list:
        raise ProtocolError("data must be an object and attack a list")
    if not results and len(attack) > MAX_ATTACK_ITEMS:
        raise ProtocolError(f"attack holds more than {MAX_ATTACK_ITEMS} entries")
    if not results:
        try:
            blob = json.dumps(data, separators=(",", ":"), ensure_ascii=False)
        except (TypeError, ValueError, RecursionError) as exc:
            raise ProtocolError(f"data is not serializable: {type(exc).__name__}") from exc
        if len(blob) > MAX_ARTIFACT_JSON:
            raise ProtocolError(f"data exceeds {MAX_ARTIFACT_JSON} serialized characters")
    return ArtifactMsg(Artifact(
        _str(obj["module"], "module"), _str(obj["kind"], "kind"), _result_text(obj["source_path"], "source_path", results),
        None if ts is None else _int(ts, "timestamp_ns", -(1 << 63), (1 << 63) - 1),
        data, tuple(_str(x, "attack") for x in attack),
    ))


def _ts(v: Any, name: str) -> int | None:
    return None if v is None else _int(v, name, -(1 << 63), (1 << 63) - 1)


def _decode_entry(obj: dict[str, Any], results: bool) -> EntryMsg:
    _keys(obj, {"path", "inode", "kind", "size", "allocated", *TIME_FIELDS})
    kind, alloc = obj["kind"], obj["allocated"]
    if kind not in ENTRY_KINDS or type(alloc) is not bool:
        raise ProtocolError("invalid entry kind or allocated flag")
    return EntryMsg(FileEntry(
        _result_text(obj["path"], "path", results), _int(obj["inode"], "inode", 0, (1 << 64) - 1), kind,
        _int(obj["size"], "size", 0, (1 << 63) - 1), alloc,
        *(_ts(obj[f], f) for f in TIME_FIELDS),
    ))
