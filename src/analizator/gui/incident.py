"""Read-only incident views over the full case, independent of Qt and active table filters."""
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from analizator.gui.i18n import tr

Row = dict[str, Any]
LOG_MODULES = frozenset({"windows.evtx", "linux.journal", "linux.syslog", "macos.syslog",
                         "macos.unifiedlog", "linux.auth", "macos.auth", "linux.logins",
                         "windows.usnjrnl", "windows.logfile", "macos.fsevents"})


def origin(row: Row) -> str:
    module = row["module"]
    if module == "mysql" and (row["kind"].startswith("binlog_") or row["kind"].endswith("_log")):
        return tr("Logs")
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
    rows.sort(key=lambda r: (r["ts_ns"], r["path"], r["source"], r.get("id", 0),
                             r.get("macb", ""), r.get("detail", "")))
    return rows, undated


LEVELS = ("critical", "high", "medium", "low", "info", "other")


def level(art: Row) -> str:
    value = str(art.get("severity", "")).casefold()
    return value if value in LEVELS else "other"


def severity_sort_key(art: Row) -> int:
    """Ascending severity runs from unspecified/info to critical."""
    return len(LEVELS) - 1 - LEVELS.index(level(art))


def finding_order(art: Row) -> tuple[int, bool, int, int]:
    return LEVELS.index(level(art)), art["ts_ns"] is None, -(art["ts_ns"] or 0), art["id"]


@dataclass
class Overview:
    levels: Counter[str]
    modules: Counter[str]
    techniques: Counter[str]
    first: str
    last: str
    undated: int
    findings: list[Row]


def overview(artifacts: list[Row]) -> Overview:
    """Count original case rows, including undated ones. Detector levels are left intact."""
    levels: Counter[str] = Counter()
    modules: Counter[str] = Counter()
    techniques: Counter[str] = Counter()
    undated = 0
    first = last = None
    for art in artifacts:
        levels[level(art)] += 1
        modules[art["module"]] += 1
        techniques.update({t.strip() for t in art["attack"].split(",") if t.strip()})
        ts = art.get("ts_ns")
        if type(ts) is not int:
            undated += 1
            continue
        if first is None or ts < first["ts_ns"]:
            first = art
        if last is None or ts > last["ts_ns"]:
            last = art
    findings = sorted(artifacts, key=finding_order)
    return Overview(levels, modules, techniques, first["time"] if first else "", last["time"] if last else "",
                    undated, findings)
