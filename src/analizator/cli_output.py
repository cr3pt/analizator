"""Text-only CLI output. Keep structured records intact for machine consumers."""
import sys
from typing import Any, TextIO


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
