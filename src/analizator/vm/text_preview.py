"""Bounded text-preview framing. Evidence paths never cross the VM boundary."""
import json
import struct

from analizator.vm import protocol as p

PAGE = 4096
MAX_TEXT = 256 << 10
META = 256
RESULTS = ("text", "strings", "empty", "no_text", "encrypted", "unavailable", "mismatch")
ENCODINGS = ("utf-8", "utf-8-sig", "utf-16", "utf-16-le", "utf-16-be", "utf-32", "cp1250", "cp1252")


def valid(request):
    return (type(request) is dict and set(request) == {"id", "sha256", "size", "offset"}
            and p.member_metadata({**request, "name": "entry"})
            and request["sha256"] is not None
            and type(request["offset"]) is int and 0 <= request["offset"] <= MAX_TEXT)


def encode(request):
    if not valid(request):
        raise ValueError("invalid VM text selection")
    raw = json.dumps(request, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return struct.pack(">H", len(raw)) + raw


def split(frame):
    if len(frame) < 3:
        raise ValueError("invalid VM text frame")
    size, = struct.unpack_from(">H", frame)
    if not 0 < size <= META or not 0 < len(frame) - size - 2 <= p.MAX_SAMPLE:
        raise ValueError("invalid VM text frame")
    request = json.loads(frame[2:2 + size].decode("ascii"), object_pairs_hook=p._unique)
    if not valid(request):
        raise ValueError("invalid VM text selection")
    return request, frame[2 + size:]


def safe_text(value):
    return "".join(c if c in "\n\t" or c.isprintable() else f"\\u{ord(c):04x}" for c in value)


def decode(raw, request):
    if not valid(request) or not 0 < len(raw) <= p.MAX_REPLY:
        raise ValueError("invalid VM text result size")
    try:
        row = json.loads(raw.decode("utf-8"), object_pairs_hook=p._unique)
    except (ValueError, RecursionError) as exc:
        raise ValueError("invalid VM text result") from exc
    if (type(row) is not dict or set(row) != {"request", "status", "text", "encoding", "line", "next", "limited"}
            or not valid(row["request"]) or row["request"] != request or row["status"] not in RESULTS
            or type(row["text"]) is not str or len(row["text"]) > PAGE or safe_text(row["text"]) != row["text"]
            or type(row["line"]) is not int or not 1 <= row["line"] <= request["offset"] + 1
            or type(row["limited"]) is not bool):
        raise ValueError("invalid VM text result")
    kind, encoding, cursor = row["status"], row["encoding"], row["next"]
    if ((kind == "text" and encoding not in ENCODINGS)
            or (kind != "text" and encoding is not None)
            or (kind in ("text", "strings") and not row["text"])
            or (kind not in ("text", "strings") and (row["text"] or row["limited"]))
            or (cursor is not None and (type(cursor) is not int or kind not in ("text", "strings")
                or cursor != request["offset"] + len(row["text"]) or not request["offset"] < cursor < MAX_TEXT))):
        raise ValueError("inconsistent VM text result")
    return row
