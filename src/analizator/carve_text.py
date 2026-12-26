# FILE: src/analizator/carve_text.py
"""Bounded literal carving of exact text bytes within unallocated ranges."""
from collections.abc import Iterator

from analizator.carve import Read, _msg
from analizator.contracts.types import Artifact

WINDOW = 4 << 20
CONTEXT = 256
MAX_HITS = 1000
ENCODINGS = (("utf8", "utf-8", "surrogateescape"), ("utf16le", "utf-16-le", "surrogatepass"))


def _text(c: str) -> bool:
    return c.isprintable() or c in "\t\r\n"


def validate(query: object) -> str:
    if type(query) is not str or not 3 <= len(query) <= 256 or not all(map(_text, query)) or not query.strip():
        raise ValueError("carve text must contain 3..256 printable characters, not just whitespace")
    return query


def _read(read: Read, offset: int, n: int) -> bytes:
    data = read(offset, n)
    if len(data) != n:
        raise OSError(f"short read while carving text at partition offset {offset}")
    return data


def _excerpt(read: Read, start: int, end: int, hit: int, needle: bytes,
             enc: str, errors: str) -> tuple[int, bytes]:
    left = min(CONTEXT, hit - start)
    right = min(CONTEXT, end - hit - len(needle))
    if enc == "utf-16-le":
        left -= left % 2
        right -= right % 2
    before = _read(read, hit - left, left).decode(enc, errors) if left else ""
    after = _read(read, hit + len(needle), right).decode(enc, errors) if right else ""
    first = max((i + 1 for i, c in enumerate(before) if not _text(c)), default=0)
    last = next((i for i, c in enumerate(after) if not _text(c)), len(after))
    prefix = before[first:].encode(enc)
    return hit - len(prefix), prefix + needle + after[:last].encode(enc)


def text_messages(read: Read, ranges: list[tuple[int, int]], query: str, limit: int,
                  errors: list[str]) -> Iterator[Artifact]:
    patterns = [(tag, enc, error, validate(query).encode(enc)) for tag, enc, error in ENCODINGS]
    overlap = max(len(pattern) for _, _, _, pattern in patterns) - 1
    seq = 0
    for start, end in ranges:
        tail = b""
        for offset in range(start, end, WINDOW):
            block = tail + _read(read, offset, min(WINDOW, end - offset))
            base = offset - len(tail)
            for tag, enc, error, needle in patterns:
                pos = max(0, len(tail) + 1 - len(needle))
                while (hit := block.find(needle, pos)) >= 0:
                    if seq == limit:
                        errors.append(f"carve text: limit of {limit} hits reached; results are partial")
                        return
                    pos = hit + 1
                    absolute = base + hit
                    excerpt, data = _excerpt(read, start, end, absolute, needle, enc, error)
                    seq += 1
                    path = f"carved/text-{tag}@{excerpt}-{absolute}"
                    yield _msg(seq, path, 0, data, False)
                    yield _msg(seq, path, len(data), b"", True, size=len(data))
            tail = block[-overlap:]
