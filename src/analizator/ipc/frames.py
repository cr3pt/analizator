"""Length-prefixed JSON frames for the parent <-> parser-worker pipe (SPEC 4.5, INTERFACES IPC).

Wire format: 4-byte big-endian payload length N, then N bytes of UTF-8 JSON (one object).
The peer is untrusted: every limit is checked BEFORE allocating or parsing.
"""
import json
import struct
from typing import Any, BinaryIO

MAX_FRAME = 4 * 1024 * 1024
_HEADER = struct.Struct(">I")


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


def read_frame(stream: BinaryIO, max_frame: int = MAX_FRAME) -> dict[str, Any] | None:
    """Next JSON object, or None on a clean end of stream (EOF exactly at a frame boundary)."""
    first = stream.read(_HEADER.size)
    if not first:
        return None
    header = first if len(first) == _HEADER.size else first + _read_exact(stream, _HEADER.size - len(first))
    (length,) = _HEADER.unpack(header)
    if length == 0 or length > max_frame:
        raise FrameError(f"frame length {length} outside 1..{max_frame}")
    payload = _read_exact(stream, length)
    try:
        obj = json.loads(payload.decode("utf-8"), parse_constant=_reject_constant,
                         object_pairs_hook=_no_duplicates)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        if isinstance(exc, FrameError):
            raise
        raise FrameError(f"invalid JSON payload: {type(exc).__name__}") from exc
    if not isinstance(obj, dict):
        raise FrameError("frame payload must be a JSON object")
    return obj


def write_frame(stream: BinaryIO, obj: dict[str, Any], max_frame: int = MAX_FRAME) -> None:
    payload = json.dumps(obj, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
    if len(payload) > max_frame:
        raise FrameError(f"frame of {len(payload)} bytes exceeds limit {max_frame}")
    stream.write(_HEADER.pack(len(payload)) + payload)
    stream.flush()
