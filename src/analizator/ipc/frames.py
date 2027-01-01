"""Length-prefixed JSON frames for the parent <-> parser-worker pipe (SPEC 4.5, INTERFACES IPC).

Wire format: 4-byte big-endian payload length N, then N bytes of UTF-8 JSON (one object).
For opt-in worker results the high bit means another segment follows. Each segment
has its own checked length. No allocation based on a claimed total size.
"""
import base64
import json
import struct
from typing import Any, BinaryIO

from analizator.ipc.messages import (
    MAX_ID,
    MAX_READ,
    PARENT_TO_WORKER,
    PROTOCOL_VERSION,
    Message,
    ProtocolError,
    ReadResult,
    decode,
    decode_read_data,
)

MAX_FRAME = 4 * 1024 * 1024
_HEADER = struct.Struct(">I")
_MORE = 1 << 31
_RESULTS = ("artifact", "entry", "error")


class FrameError(ValueError):
    """Malformed, oversized or truncated frame. The connection must be closed."""


def _reject_constant(name: str) -> Any:
    raise FrameError(f"non-finite number {name} not allowed")


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise FrameError(f"duplicate key {key!r}")
        out[key] = value
    return out


def _read_exact(stream: BinaryIO, n: int) -> bytes:
    chunks: list[bytes] = []
    while n > 0:
        chunk = stream.read(n)
        if not chunk:
            raise FrameError("truncated frame")
        chunks.append(chunk)
        n -= len(chunk)
    return b"".join(chunks)


def read_frame(stream: BinaryIO, max_frame: int = MAX_FRAME, *, results: bool = False) -> dict[str, Any] | None:
    """Next JSON object, or None on a clean end of stream (EOF exactly at a frame boundary)."""
    obj = _read_frame(stream, max_frame, results, None)
    assert not isinstance(obj, ReadResult)
    return obj


def _read_prefix(ident: int) -> bytes:
    return b'{"v":%d,"type":"read_result","id":%d,"data":"' % (PROTOCOL_VERSION, ident)


def read_reply(stream: BinaryIO, expected_read_id: int | None) -> Message | None:
    """Receive one parent reply, optimizing only the exact write_read_result format."""
    obj = _read_frame(stream, MAX_FRAME, False, expected_read_id)
    if obj is None or isinstance(obj, ReadResult):
        return obj
    return decode(obj, PARENT_TO_WORKER)


def _read_frame(stream: BinaryIO, max_frame: int, results: bool,
                expected_read_id: int | None) -> dict[str, Any] | ReadResult | None:
    first = stream.read(_HEADER.size)
    if not first:
        return None
    header = first if len(first) == _HEADER.size else first + _read_exact(stream, _HEADER.size - len(first))
    (length,) = _HEADER.unpack(header)
    payload: bytes | bytearray
    segmented = bool(length & _MORE)
    if segmented:
        if not results:
            raise FrameError("frame length outside single-frame protocol")
        payload = bytearray()
        while length & _MORE:
            if length != _MORE | max_frame:
                raise FrameError("invalid continuation length")
            payload.extend(_read_exact(stream, max_frame))
            length, = _HEADER.unpack(_read_exact(stream, _HEADER.size))
        if not 0 < length <= max_frame:
            raise FrameError("invalid final segment length")
        payload.extend(_read_exact(stream, length))
    else:
        if length == 0 or length > max_frame:
            raise FrameError(f"frame length {length} outside 1..{max_frame}")
        payload = _read_exact(stream, length)
        if type(expected_read_id) is int and 0 <= expected_read_id <= MAX_ID:
            prefix = _read_prefix(expected_read_id)
            if payload.startswith(prefix) and payload.endswith(b'"}') and length >= len(prefix) + 2:
                # Strict base64 excludes JSON escapes, quotes and extra fields.
                # On failure let the original parser handle escapes and diagnostics.
                try:
                    return ReadResult(expected_read_id, decode_read_data(memoryview(payload)[len(prefix):-2]))
                except ProtocolError:
                    pass
    try:
        text = payload.decode("utf-8")
        del payload  # release the wire buffer before materializing the object graph
        obj = json.loads(text, parse_constant=_reject_constant,
                         object_pairs_hook=_no_duplicates)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        if isinstance(exc, FrameError):
            raise
        raise FrameError(f"invalid JSON payload: {type(exc).__name__}") from exc
    if not isinstance(obj, dict):
        raise FrameError("frame payload must be a JSON object")
    if segmented and obj.get("type") not in _RESULTS:
        raise FrameError("only worker results can be segmented")
    return obj


def write_frame(stream: BinaryIO, obj: dict[str, Any], max_frame: int = MAX_FRAME, *, results: bool = False) -> None:
    text = json.dumps(obj, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    if results and obj.get("type") in _RESULTS and 0 < max_frame < _MORE and len(text) > max_frame:
        # Keep at most one segment plus one UTF-8 conversion block alongside the JSON text.
        # Hold a full final segment until it is known that more input follows.
        pending = bytearray()
        step = min(65536, max_frame)
        for start in range(0, len(text), step):
            chunk = memoryview(text[start:start + step].encode("utf-8"))
            while chunk:
                if len(pending) == max_frame:
                    stream.write(_HEADER.pack(_MORE | max_frame))
                    stream.write(pending)
                    pending.clear()
                n = min(len(chunk), max_frame - len(pending))
                pending.extend(chunk[:n])
                chunk = chunk[n:]
        stream.write(_HEADER.pack(len(pending)))
        stream.write(pending)
        stream.flush()
        return
    payload = text.encode("utf-8")
    del text
    if len(payload) <= max_frame:
        stream.write(_HEADER.pack(len(payload)) + payload)
    elif results and obj.get("type") in _RESULTS and 0 < max_frame < _MORE:
        view = memoryview(payload)
        for start in range(0, len(payload), max_frame):
            part = view[start:start + max_frame]
            more = _MORE if start + len(part) < len(payload) else 0
            stream.write(_HEADER.pack(more | len(part)))
            stream.write(part)
    else:
        raise FrameError(f"frame of {len(payload)} bytes exceeds limit {max_frame}")
    stream.flush()


def write_read_result(stream: BinaryIO, reply: ReadResult) -> None:
    """Write the same single JSON frame without re-encoding a large ASCII string."""
    if type(reply.id) is not int or not 0 <= reply.id <= MAX_ID:
        raise FrameError("invalid read result id")
    if len(reply.data) > MAX_READ:
        raise FrameError("read result exceeds read limit")
    # Only bounded integers and standard base64 (no JSON escapes) vary.
    prefix = _read_prefix(reply.id)
    data = base64.b64encode(reply.data)
    suffix = b'"}'
    size = len(prefix) + len(data) + len(suffix)
    if size > MAX_FRAME:
        raise FrameError("read result exceeds frame limit")
    stream.write(_HEADER.pack(size) + prefix)
    stream.write(data)
    stream.write(suffix)
    stream.flush()
