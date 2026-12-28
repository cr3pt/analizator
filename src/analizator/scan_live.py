"""Private, display-only hit stream from the scan coordinator to its GUI."""
import json
import os
import re
from dataclasses import dataclass
from uuid import uuid4

from analizator.cli_output import stderr_line
from analizator.contracts.types import Artifact
from analizator.live_review import KEY
from analizator.timeutil import to_iso

CHANNEL = "ANALIZATOR_SCAN_LIVE"
_PREFIX = re.compile(r"hits-[0-9a-f]{32}:")
COLUMNS = ("severity", "kind", "path", "summary")
_LIMITS = (32, 96, 512, 200)
_MAX_MESSAGE = 23000  # ensure_ascii may need 12 characters per Unicode code point
_MARKER = "rollback"


@dataclass(frozen=True, slots=True)
class ReviewableHit(Artifact):
    # Added by the coordinator only, never decoded from worker messages.
    review_key: str = ""


_DETAIL_KEYS = ("title", "rule", "signature", "event_id", "record_id", "channel", "computer",
                "description", "target", "target_path", "local_base_path", "relative_path", "working_dir",
                "target_created_ns", "target_modified_ns", "target_accessed_ns", "target_size_low32",
                "network_share", "extension", "detected", "looks_like",
                "arguments", "reason", "usn", "file_reference", "parent_reference", "flags",
                "size", "sha256", "mtime_ns", "btime_ns", "offset", "label")


def _short(value: str, limit: int) -> str:
    return value if len(value) <= limit else value[:limit - 1] + "…"


def decode(text: str) -> str | list[str] | None:
    if text == _MARKER:
        return text
    if len(text) > _MAX_MESSAGE:
        return None
    try:
        row = json.loads(text)
    except (ValueError, RecursionError):
        return None
    if (type(row) is list and len(row) == len(COLUMNS) + 3
            and all(type(value) is str and len(value) <= limit
                    for value, limit in zip(row, (*_LIMITS, 128, 32, 11000), strict=True))
            and KEY.fullmatch(row[5])):
        return row
    return None


class LiveHits:
    def __init__(self) -> None:
        prefix = os.environ.get(CHANNEL, "")
        self.prefix = prefix if _PREFIX.fullmatch(prefix) else ""

    def _emit(self, payload: str) -> None:
        try:
            if prefix := self.prefix:
                stderr_line(prefix + payload)
        except OSError:
            # Preview must not affect evidence processing or checkpoint publication.
            self.prefix = ""

    def hit(self, art: Artifact) -> Artifact:
        if not self.prefix:
            return art
        data = art.data
        summary = ""
        for key in ("title", "rule", "signature", "local_base_path", "relative_path", "label"):
            value = data.get(key)
            if isinstance(value, str) and value:
                summary = value
                break
        if not summary and art.kind == "evtx_event" and type(data.get("event_id")) is int:
            summary = f"EVTX {data['event_id']}"
        severity = data.get("severity")
        fields = (severity if isinstance(severity, str) else "-", art.kind, art.source_path, summary)
        details: dict[str, object] = {}
        stamp = art.timestamp_ns
        if type(stamp) is int and -(1 << 63) <= stamp < 1 << 63:
            details["timestamp_utc"] = to_iso(stamp)
        for name in _DETAIL_KEYS:
            value = data.get(name)
            if isinstance(value, str):
                details[name] = _short(value, 128)
            elif type(value) in (int, float, bool) and (type(value) is not int or value.bit_length() <= 64):
                details[name] = value
        preview = json.dumps(details, ensure_ascii=False, separators=(",", ":"), allow_nan=True)
        key = uuid4().hex
        row = [_short(v, n) for v, n in zip(fields, _LIMITS, strict=True)]
        row.extend((_short(art.module, 128), key, preview))
        encoded = json.dumps(row, ensure_ascii=True, separators=(",", ":"))
        if len(encoded) > _MAX_MESSAGE:
            row[-1] = "{}"
            encoded = json.dumps(row, ensure_ascii=True, separators=(",", ":"))
        self._emit(encoded)
        return ReviewableHit(art.module, art.kind, art.source_path, art.timestamp_ns, art.data, art.attack, key)

    def rollback(self) -> None:
        if self.prefix:
            self._emit("rollback")
