"""Diagnostic events, separate from audit, command output and raw worker stderr."""
import os
import re
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import TextIO

from analizator import __version__
from analizator.private_output import check_destination, private_opener

CHANNEL = "ANALIZATOR_DIAG_CHANNEL"
_target: ContextVar[tuple[bool, TextIO | None, str]] = ContextVar("diagnostics", default=(False, None, ""))
_TOKEN = re.compile(r"[a-zA-Z0-9_.-]{1,80}")


def verbose() -> bool:
    return _target.get()[0]


def enabled() -> bool:
    return any(_target.get())


def header() -> str:
    return f"analizator={__version__} python={sys.version.split()[0]} os={sys.platform} pid={os.getpid()}"


def new_log(path: str, allow_indexing: bool = False) -> TextIO:
    check_destination(path, allow_indexing)
    return open(path, "x", encoding="utf-8", opener=private_opener)


def write(line: str) -> None:
    echo, file, channel = _target.get()
    if echo or channel:
        print((channel or "[verbose] ") + line, file=sys.stderr, flush=True)
    if file is not None:
        try:
            file.write(line + "\n")
            file.flush()
        except OSError:
            _target.set((echo, None, channel))
            print("warning: diagnostic log write failed", file=sys.stderr)


def event(name: str, **fields: object) -> None:
    """Only call with internal labels, counters and enum values. Never pass user text."""
    if not enabled():
        return
    stamp = datetime.now(UTC).isoformat(timespec="milliseconds")
    parts = [stamp, name]
    for key, value in fields.items():
        if value is not None and _TOKEN.fullmatch(str(value)):
            parts.append(f"{key}={value}")
    write(" ".join(parts))


@contextmanager
def session(command: str, echo: bool, path: str | None, allow_indexing: bool) -> Iterator[None]:
    channel = os.environ.pop(CHANNEL, "")
    if not re.fullmatch(r"diag-[0-9a-f]{32}:", channel):
        channel = ""
    file = new_log(path, allow_indexing) if path else None
    token = _target.set((echo, file, channel))
    try:
        if enabled():
            write(header())
        event("start", command=command)
        yield
    except BaseException as exc:
        event("failure", kind=type(exc).__name__, errno=getattr(exc, "errno", None))
        raise
    finally:
        _target.reset(token)
        if file is not None:
            file.close()
