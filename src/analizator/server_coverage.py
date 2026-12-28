"""Log stages with one independently verifiable decision per input file."""
from collections.abc import Callable, Iterable, Iterator
from typing import Any

from analizator.contracts.types import Artifact, FileEntry

TEXT_SERVER_STAGES = ("iis", "apache", "nginx", "exchange", "postgresql", "redis", "ssh")


def observe(entries: Iterable[FileEntry], *, detector: str, include: Callable[[FileEntry], bool],
            scan: Callable[[Iterable[FileEntry]], Iterator[Artifact]], errors: list[str], fs: Any,
            trace: Any) -> Iterator[Artifact]:
    """Record positive, precise coverage; silence is not a negative result."""
    for entry in entries:
        if not include(entry):
            continue
        trace.record(entry, detector=detector, state="assigned")
        before = len(errors), len(getattr(fs, "errors", ()))
        found = False
        # The registered text server parsers have file-local parsers and bounds.
        # Do not mark the file if the generator is interrupted before it returns.
        for record in scan((entry,)):
            found = True
            yield record
        if before != (len(errors), len(getattr(fs, "errors", ()))):
            trace.record(entry, detector=detector, state="failed", reason="parser_warning")
        elif found:
            trace.record(entry, detector=detector, state="checked", reason="records_parsed")
        else:
            trace.record(entry, detector=detector, state="assigned", reason="no_confirmed_records")
