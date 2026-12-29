"""Small allowlisted projection of analysis settings, never command lines or environment."""
import re
from typing import Any

from analizator.case_scans import warning_texts
from analizator.cli_output import printable
from analizator.timeutil import to_iso

_HEX64 = re.compile(r"[0-9a-f]{64}")
_VERSION = re.compile(r"[0-9]{1,6}(?:\.[0-9]{1,6}){1,3}")
_MISSING = "Not recorded"


def _count(value: object) -> int | str:
    return value if type(value) is int and 0 <= value < 2**63 else _MISSING


def _digest(value: object) -> str:
    return value if isinstance(value, str) and _HEX64.fullmatch(value) else _MISSING


def _object(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def scan_parameter_blocks(audit: list[dict[str, Any]], verified_count: int, tz: str | None,
                          max_rows: int) -> list[tuple[Any, ...]]:
    # Match the main scan implementation's detector names without accepting arbitrary text.
    from analizator.commands_fs import SCAN_DETECTORS
    allowed_names = {name for _, name in SCAN_DETECTORS} | {"hashes", "yara", "clamav", "deep_browsers", "deep_formats"}
    rows = []
    for event in audit[:verified_count]:
        if event.get("action") != "scan_start":
            continue
        data = _object(event.get("details"))
        names = data.get("detectors")
        if isinstance(names, list):
            detectors = ", ".join(sorted({name for name in names if isinstance(name, str) and name in allowed_names}))
        else:
            detectors = ""
        parser = data.get("parser_process")
        raw_version = data.get("tool_version")
        version = raw_version if isinstance(raw_version, str) and _VERSION.fullmatch(raw_version) else _MISSING
        scan_ts = event.get("ts_ns")
        when = to_iso(scan_ts, tz) if type(scan_ts) is int and 0 <= scan_ts < 2**63 else _MISSING
        shadow = data.get("shadow")
        if type(shadow) is int and 0 < shadow < 2**63:
            view = f"VSS {shadow}"
        elif isinstance(data.get("snapshot"), str) and data["snapshot"]:
            view = "Named snapshot (name omitted)"
        elif "shadow" in data and "snapshot" in data and shadow is None and data["snapshot"] is None:
            view = "Current volume"
        else:
            view = _MISSING
        yara = _object(data.get("yara"))
        clamav = _object(data.get("clamav"))
        rows.append([when, version, _count(data.get("partition")), _count(data.get("offset")),
                     _count(data.get("volume")), view, detectors or _MISSING,
                     parser if parser in ("worker", "in-process") else _MISSING,
                     _digest(yara.get("sha256")), _count(clamav.get("max_size"))])
    title = ("h2", "Recorded disk scan parameters")
    if not rows:
        hint = "No scan settings in the verified audit prefix."
        return [title, ("p", hint, "")]
    return [title,
            ("p", "Paths, arguments, snapshot names and environment are omitted. These are recorded settings, "
                  "not a guarantee that a scan finished or that its databases are still available.", ""),
            ("table", ["Started", "Tool version", "Partition", "Partition offset (bytes)", "Volume", "View",
                       "Enabled detectors", "Parser process", "YARA rules SHA-256", "ClamAV size limit (bytes)"],
             rows[:max(0, max_rows)], []),
            ("p", f"Scan configurations shown: {min(len(rows), max(0, max_rows))} of {len(rows)}.", "")]


def scan_warning_blocks(audit: list[dict[str, Any]], verified_count: int, tz: str | None) -> list[tuple[Any, ...]]:
    blocks = []
    for event in audit[:verified_count]:
        action = event.get("action")
        if action not in ("scan_done", "scan_failed", "scan_cancelled", "hashlist_done"):
            continue
        details = _object(event.get("details"))
        count = details.get("errors")
        if type(count) is not int or count <= 0:
            continue
        ts = event.get("ts_ns")
        when = to_iso(ts, tz) if type(ts) is int and 0 <= ts < 2**63 else _MISSING
        target = event.get("target")
        source = printable(target) if isinstance(target, str) else _MISSING
        messages = warning_texts(details)
        blocks.append(("p", f"{when} | {source}", ""))
        if messages:
            blocks.extend(("p", printable(message), "warn") for message in messages)
        else:
            blocks.append(("p", f"{count} warning(s); individual messages were not recorded.", "warn"))
    title = ("h2", "Recorded scan and hash list warnings")
    note = ("p", "These warnings describe gaps reported by the tool. No recorded warning does not prove complete coverage.", "")
    return [title, note, *blocks]
