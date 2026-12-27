# FILE: src/analizator/progress_line.py
"""Progress of a long CLI command on stderr.

--progress: "progress: <text>" lines, read by the GUI (gui/background.py parses "NN% ETA ..." in
them). Without it, on a terminal: one line rewritten in place, cleared at the end. Otherwise
(stderr is a file or a pipe) nothing, so logs and tests see only the result.
"""
import sys
import time
from collections.abc import Callable
from typing import TextIO

from analizator.cli_output import stderr_line

EVERY = 0.5  # seconds between lines
WIDTH = 120


class ProgressLine:
    def __init__(self, lines: bool, stream: TextIO | None = None,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.stream = stream or sys.stderr
        self.lines = lines
        self.tty = not lines and self.stream.isatty()
        self.clock = clock
        self._last = float("-inf")
        self._shown = False

    def due(self) -> bool:
        """Skip expensive ETA formatting between updates."""
        return (self.lines or self.tty) and self.clock() - self._last >= EVERY

    def show(self, text: str, force: bool = False) -> None:
        if not (self.lines or self.tty):
            return
        now = self.clock()
        if not force and now - self._last < EVERY:
            return
        self._last = now
        if self.lines:
            stderr_line(f"progress: {text}", self.stream)
        else:
            self.stream.write(f"\r{text[:WIDTH]}\x1b[K")
            self.stream.flush()
            self._shown = True

    def close(self) -> None:
        if self._shown:
            self.stream.write("\r\x1b[K")
            self.stream.flush()
            self._shown = False
