"""Read-only incident views over the full case, independent of Qt and active table filters."""
from collections.abc import Iterable
from typing import Any

from analizator.gui.i18n import tr

Row = dict[str, Any]
LOG_MODULES = frozenset({"windows.evtx", "linux.journal", "linux.syslog", "macos.syslog",
                         "macos.unifiedlog", "linux.auth", "macos.auth", "linux.logins",
                         "windows.usnjrnl", "windows.logfile", "macos.fsevents"})


def origin(row: Row) -> str:
    module = row["module"]
    if module == "memory" or module.startswith("memory.") or row["kind"] == "vol_row":
        return tr("Memory")
    if module in LOG_MODULES:
        return tr("Logs")
    return tr("Artifact")


def super_timeline(export: Iterable[Row], artifacts: Iterable[Row]) -> tuple[list[Row], int]:
    """Take just MACB from the export. Saved artifact copies would double-count live rows."""
    rows = []
    for event in export:
        if event["source"] == "fs" and event["kind"] == "macb":
            event["origin"] = tr("File system")
            rows.append(event)
    undated = 0
    for art in artifacts:
        if type(art.get("ts_ns")) is not int:
            undated += 1
            continue
        rows.append({**art, "origin": origin(art), "source": art["module"], "macb": ""})
    rows.sort(key=lambda r: (r["ts_ns"], r["path"], r["source"], r.get("id", 0)))
    return rows, undated
