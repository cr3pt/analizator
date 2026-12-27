"""Private, display-only hit stream from the scan coordinator to its GUI."""
import json
import os
import re
from typing import TYPE_CHECKING

from analizator.cli_output import stderr_line

if TYPE_CHECKING:
    from analizator.contracts.types import Artifact

CHANNEL = "ANALIZATOR_SCAN_LIVE"
_PREFIX = re.compile(r"hits-[0-9a-f]{32}:")
COLUMNS = ("severity", "kind", "path", "summary")
_LIMITS = (32, 96, 512, 200)
_MAX_MESSAGE = 12000  # ensure_ascii may need 12 characters per Unicode code point
_MARKER = "rollback"


def decode(text: str) -> str | list[str] | None:
    if text == _MARKER:
        return text
    if len(text) > _MAX_MESSAGE:
        return None
    try:
        row = json.loads(text)
    except (ValueError, RecursionError):
        return None
    if (type(row) is list and len(row) == len(COLUMNS)
            and all(type(value) is str and len(value) <= limit for value, limit in zip(row, _LIMITS, strict=True))):
        return row
    return None


class LiveHits:
    def __init__(self) -> None:
        prefix = os.environ.get(CHANNEL, "")
        self.prefix = prefix if _PREFIX.fullmatch(prefix) else ""

    def _emit(self, payload: str) -> None:
        try:
            stderr_line(self.prefix + payload)
        except OSError:
            # Preview must not affect evidence processing or checkpoint publication.
            self.prefix = ""

    def hit(self, art: Artifact) -> None:
        if not self.prefix:
            return
        data = art.data
        summary = ""
        for key in ("title", "rule", "signature", "label"):
            value = data.get(key)
            if isinstance(value, str) and value:
                summary = value
                break
        if not summary and art.kind == "evtx_event" and type(data.get("event_id")) is int:
            summary = f"EVTX {data['event_id']}"
        severity = data.get("severity")
        fields = (severity if isinstance(severity, str) else "-", art.kind, art.source_path, summary)
        self._emit(json.dumps([v if len(v) <= n else v[:n - 1] + "…" for v, n in zip(fields, _LIMITS, strict=True)],
                              ensure_ascii=True, separators=(",", ":")))

    def rollback(self) -> None:
        if self.prefix:
            self._emit("rollback")
