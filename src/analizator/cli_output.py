"""Text-only CLI output. Keep structured records intact for machine consumers."""
import sys
from collections.abc import Callable, Mapping
from threading import Lock
from typing import Any, TextIO

_STDERR_LINE_LOCK = Lock()


def stderr_line(text: str, stream: TextIO | None = None) -> None:
    """Keep simultaneous progress and preview lines intact."""
    stream = sys.stderr if stream is None else stream
    with _STDERR_LINE_LOCK:
        stream.write(text + "\n")
        stream.flush()


def printable(s: str) -> str:
    """Neutralise terminal control sequences coming from hostile file names."""
    return "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in s)


def print_row(*fields: object) -> None:
    print("\t".join(printable(str(field)) for field in fields))


class _Terminal:
    """Stream wrapper for structured text shown on a terminal: line ends stay, other controls are escaped."""

    def __init__(self, stream: TextIO) -> None:
        self._stream = stream

    def write(self, text: str) -> int:
        self._stream.write("".join(c if c in "\r\n\t" else printable(c) for c in text))
        return len(text)


def structured_stdout() -> Any:
    """Raw stdout for files and pipes, a neutralising wrapper when a person reads it directly."""
    return _Terminal(sys.stdout) if sys.stdout.isatty() else sys.stdout


def format_import_counts(summary: Mapping[str, object], translate: Callable[[str], str] = str) -> str:
    """The terminal and GUI show the same counters; only their fixed labels are translated."""
    stored = ("would_store", "Would store") if summary.get("preview") is True else ("stored", "Stored")
    fields = (
        ("found", "Findings in export"), stored, ("linked", "Linked to EVTX"),
        ("unlinked", "Without confirmed EVTX link"), ("correlation_summaries", "Correlation summaries"),
        ("duplicates_exact", "Repeated export positions"),
        ("duplicates_incremental", "Confirmed overlap with earlier exports"),
        ("skipped_rows", "Skipped rows"),
    )
    counts = [summary.get(key) for key, _ in fields]
    if any(type(n) is not int or n < 0 for n in counts):
        raise ValueError("invalid import summary counters")
    return "; ".join(f"{translate(label)}: {n}" for (_, label), n in zip(fields, counts, strict=True))
